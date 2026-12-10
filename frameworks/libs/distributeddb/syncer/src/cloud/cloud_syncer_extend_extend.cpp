/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
#include "cloud_syncer.h"

#include <cstdint>
#include <utility>
#include <unordered_map>

#include "cloud/cloud_db_constant.h"
#include "cloud/cloud_storage_utils.h"
#include "cloud/asset_operation_utils.h"
#include "cloud/icloud_db.h"
#include "cloud_sync_tag_assets.h"
#include "cloud_sync_utils.h"
#include "db_errno.h"
#include "kv_store_errno.h"
#include "log_print.h"
#include "res_finalizer.h"
#include "runtime_context.h"
#include "store_types.h"
#include "version.h"

namespace DistributedDB {
namespace {
    constexpr const int MAX_EXPIRED_CURSOR_COUNT = 1;
    constexpr const uint64_t MAX_DOWNLOAD_LOOP_TIMES = 10000;
    constexpr const uint64_t WARNING_DOWNLOAD_PERIOD = 100;
}

int CloudSyncer::BatchDelete(Info &deleteInfo, CloudSyncData &uploadData, InnerProcessInfo &innerProcessInfo)
{
    uint32_t retryCount = 0;
    std::unordered_map<std::string, Type> gidBackupByHashKey;
    std::shared_ptr<DataBaseSchema> cloudSchema;
    bool isNoPkTable = false;
    if (storageProxy_->GetCloudDbSchema(cloudSchema) == E_OK && cloudSchema != nullptr) {
        for (const auto &table : cloudSchema->tables) {
            if (table.name == uploadData.tableName) {
                isNoPkTable = CloudSyncUtils::IsNoPrimaryKeyTable(table);
                break;
            }
        }
    }
    if (isNoPkTable) {
        CloudSyncUtils::BackupDelDataExtendGid(uploadData.delData, gidBackupByHashKey);
    }
    ErrorDetail externalDetail;
    int errCode = cloudDB_.BatchDelete(uploadData.tableName, uploadData.delData, deleteInfo, retryCount,
        externalDetail);
    if (isNoPkTable) {
        CloudSyncUtils::RestoreDelDataExtendGid(uploadData.delData, gidBackupByHashKey);
    }
    FillCloudErrorInfoFromProxy(errCode, externalDetail, innerProcessInfo);
    innerProcessInfo.upLoadInfo.successCount += deleteInfo.successCount;
    innerProcessInfo.upLoadInfo.deleteCount += deleteInfo.successCount;
    innerProcessInfo.upLoadInfo.failCount += deleteInfo.failCount;
    CloudSyncUtils::FillCloudErrorActionFromExtend(uploadData.delData.extend, innerProcessInfo);
    if (errCode == -E_CLOUD_VERSION_CONFLICT) {
        ProcessVersionConflictInfo(innerProcessInfo, retryCount);
    }
    if (errCode != E_OK) {
        LOGE("[CloudSyncer] Failed to batch delete, %d", errCode);
        storageProxy_->FillCloudGidAndLogIfSuccess(OpType::DELETE, uploadData);
        return errCode;
    }
    errCode = storageProxy_->FillCloudLogAndAsset(OpType::DELETE, uploadData);
    if (errCode != E_OK) {
        LOGE("[CloudSyncer] Failed to fill back when doing upload delData, %d.", errCode);
    }
    return errCode;
}

int CloudSyncer::HandleDownloadResultForAsyncDownload(const DownloadItem &downloadItem, InnerProcessInfo &info,
    DownloadCommitList &commitList, uint32_t &successCount)
{
    int errCode = storageProxy_->StartTransaction(TransactType::IMMEDIATE, true);
    if (errCode != E_OK) {
        LOGE("[CloudSyncer] start transaction Failed before handle async download.");
        return errCode;
    }
    errCode = CommitDownloadAssetsForAsyncDownload(downloadItem, info, commitList, successCount);
    if (errCode != E_OK) {
        successCount = 0;
        int ret = E_OK;
        if (errCode == -E_REMOVE_ASSETS_FAILED) {
            // remove assets failed no effect to asset status, just commit
            ret = storageProxy_->Commit(true);
            LOGE("[CloudSyncer] commit async download assets failed %d commit ret %d", errCode, ret);
        } else {
            ret = storageProxy_->Rollback(true);
            LOGE("[CloudSyncer] commit async download assets failed %d rollback ret %d", errCode, ret);
        }
        return errCode;
    }
    errCode = storageProxy_->Commit(true);
    if (errCode != E_OK) {
        successCount = 0;
        LOGE("[CloudSyncer] commit async download assets failed %d", errCode);
    }
    return errCode;
}

int CloudSyncer::CommitDownloadAssetsForAsyncDownload(const DownloadItem &downloadItem, InnerProcessInfo &info,
    DownloadCommitList &commitList, uint32_t &successCount)
{
    int errCode = storageProxy_->SetLogTriggerStatus(false, true);
    if (errCode != E_OK) {
        return errCode;
    }
    for (auto &item : commitList) {
        std::string gid = std::get<0>(item); // 0 means gid is the first element in assetsInfo
        // 1 means assetsMap info [colName, assets] is the forth element in downloadList[i]
        std::map<std::string, Assets> assetsMap = std::get<1>(item);
        bool setAllNormal = std::get<2>(item); // 2 means whether the download return is E_OK
        LockStatus status = LockStatus::BUTT;
        errCode = storageProxy_->GetLockStatusByGid(info.tableName, gid, status);
        if (errCode == E_OK && status != LockStatus::UNLOCK) {
            continue;
        }

        bool isExistAssetDownloadFail = false;
        if (!downloadItem.recordConflict) {
            errCode = FillCloudAssetsForOneRecord(gid, assetsMap, info, setAllNormal, isExistAssetDownloadFail);
            if (errCode != E_OK) {
                break;
            }
        }

        errCode = UpdateRecordFlagForOneRecord(gid, downloadItem, info, isExistAssetDownloadFail);
        if (errCode != E_OK) {
            break;
        }
        successCount++;
    }
    int ret = storageProxy_->SetLogTriggerStatus(true, true);
    return errCode == E_OK ? ret : errCode;
}

void CloudSyncer::TriggerAsyncDownloadAssetsIfNeed()
{
    if (!storageProxy_->IsExistTableContainAssets()) {
        LOGD("[CloudSyncer] No exist table contain assets, skip async download asset check");
        return;
    }
    TaskId taskId = INVALID_TASK_ID;
    {
        std::lock_guard<std::mutex> autoLock(dataLock_);
        if (asyncTaskId_ != INVALID_TASK_ID || closed_) {
            LOGI("[CloudSyncer] No need generate async task now asyncTaskId %" PRIu64 " closed %d",
                asyncTaskId_, static_cast<int>(closed_));
            return;
        }
        lastTaskId_--;
        if (lastTaskId_ == INVALID_TASK_ID) {
            lastTaskId_ = UINT64_MAX;
        }
        taskId = lastTaskId_;
        IncObjRef(this);
    }
    int errCode = RuntimeContext::GetInstance()->ScheduleTask([taskId, this]() {
        LOGI("[CloudSyncer] Exec asyncTaskId %" PRIu64 " begin", taskId);
        ExecuteAsyncDownloadAssets(taskId);
        LOGI("[CloudSyncer] Exec asyncTaskId %" PRIu64 " finished", taskId);
        scheduleTaskCount_--;
        DecObjRef(this);
    });
    if (errCode == E_OK) {
        LOGI("[CloudSyncer] Schedule asyncTaskId %" PRIu64 " success", taskId);
        scheduleTaskCount_++;
    } else {
        LOGW("[CloudSyncer] Schedule BackgroundDownloadAssetsTask failed %d", errCode);
        DecObjRef(this);
    }
}

void CloudSyncer::ExecuteAsyncDownloadAssets(TaskId taskId)
{
    {
        std::lock_guard<std::mutex> autoLock(dataLock_);
        if (asyncTaskId_ != INVALID_TASK_ID || closed_) {
            LOGI("[CloudSyncer] No need exec async task now asyncTaskId %" PRIu64 " closed %d",
                asyncTaskId_, static_cast<int>(closed_));
            return;
        }
        asyncTaskId_ = taskId;
    }
    BackgroundDownloadAssetsTask();
    {
        std::lock_guard<std::mutex> autoLock(dataLock_);
        asyncTaskId_ = INVALID_TASK_ID;
    }
    asyncTaskCv_.notify_all();
}

TaskId CloudSyncer::GetCurrentTaskId()
{
    std::lock_guard<std::mutex> guard(dataLock_);
    return currentContext_.currentTaskId;
}

int32_t CloudSyncer::GetHeartbeatCount(TaskId taskId)
{
    std::lock_guard<std::mutex> autoLock(heartbeatMutex_);
    auto it = heartbeatCount_.find(taskId);
    return it == heartbeatCount_.end() ? 0 : it->second;
}

void CloudSyncer::RemoveHeartbeatData(TaskId taskId)
{
    std::lock_guard<std::mutex> autoLock(heartbeatMutex_);
    heartbeatCount_.erase(taskId);
    failedHeartbeatCount_.erase(taskId);
}

void CloudSyncer::ExecuteHeartBeatTask(TaskId taskId)
{
    if (GetCurrentTaskId() != taskId) {
        RemoveHeartbeatData(taskId);
        DecObjRef(this);
        return;
    }
    if (GetHeartbeatCount(taskId) >= HEARTBEAT_PERIOD) {
        // heartbeat block twice should finish task now
        SetTaskFailed(taskId, -E_CLOUD_ERROR, "",
            ProcessNotifier::MakeDetailCode(SyncStage::GENERAL, DetailCode::CLOUD_HEARTBEAT_BLOCKED));
    } else {
        ErrorDetail externalDetail;
        int ret = cloudDB_.HeartBeat(externalDetail);
        if (ret != E_OK) {
            HeartBeatFailed(taskId, ret, externalDetail);
        } else {
            std::lock_guard<std::mutex> autoLock(heartbeatMutex_);
            auto failedIt = failedHeartbeatCount_.find(taskId);
            if (failedIt != failedHeartbeatCount_.end()) {
                failedIt->second = 0;
            }
        }
    }
    {
        std::lock_guard<std::mutex> autoLock(heartbeatMutex_);
        auto countIt = heartbeatCount_.find(taskId);
        if (countIt != heartbeatCount_.end()) {
            countIt->second--;
        }
    }
    if (GetCurrentTaskId() != taskId) {
        RemoveHeartbeatData(taskId);
    }
    DecObjRef(this);
}

void CloudSyncer::SetCloudConflictHandler(const std::shared_ptr<ICloudConflictHandler> &handler)
{
    cloudDB_.SetCloudConflictHandler(handler);
}

int CloudSyncer::WaitAsyncGenLogTaskFinished(TaskId triggerTaskId)
{
    if (storageProxy_ == nullptr) {
        LOGE("[WaitAsyncGenLogTaskFinished] Invalid storage.");
        return -E_INVALID_DB;
    }
    std::vector<std::string> tables;
    {
        std::lock_guard<std::mutex> autoLock(dataLock_);
        if (cloudTaskInfos_.find(triggerTaskId) == cloudTaskInfos_.end()) {
            LOGW("[WaitAsyncGenLogTaskFinished] Abort wait because of invalid task id");
            return -E_INVALID_DB;
        }
        tables = cloudTaskInfos_[triggerTaskId].table;
    }
    return storageProxy_->WaitAsyncGenLogTaskFinished(tables);
}

void CloudSyncer::RetainCurrentTaskInfo(TaskId taskId)
{
    std::multimap<int, TaskId, std::greater<int>> retainQueue;
    for (const auto &kv : std::as_const(taskQueue_)) {
        if (kv.second == taskId) {
            retainQueue.emplace(kv.first, kv.second);
            break;
        }
    }
    taskQueue_ = std::move(retainQueue);
    // clear task info and retain current taskinfo
    auto cloudTaskIter = cloudTaskInfos_.find(taskId);
    if (cloudTaskIter != cloudTaskInfos_.end()) {
        const CloudTaskInfo cloudTaskInfo = cloudTaskIter->second;
        cloudTaskInfos_.clear();
        cloudTaskInfos_.emplace(taskId, cloudTaskInfo);
    } else {
        cloudTaskInfos_.clear();
    }
    auto resumeTaskIter = resumeTaskInfos_.find(taskId);
    if (resumeTaskIter != resumeTaskInfos_.end()) {
        const ResumeTaskInfo resumeTaskInfo = resumeTaskIter->second;
        resumeTaskInfos_.clear();
        resumeTaskInfos_.emplace(taskId, resumeTaskInfo);
    } else {
        resumeTaskInfos_.clear();
    }
}

void CloudSyncer::SetCurrentTmpError(int errCode, const std::string &errorMessage)
{
    std::lock_guard<std::mutex> guard(dataLock_);
    if (cloudTaskInfos_.find(currentContext_.currentTaskId) == cloudTaskInfos_.end()) {
        return;
    }
    // compose the internal detail so the no-abort error also writes a full triple
    uint32_t detailCode = 0u;
    std::string msg = errorMessage;
    ProcessNotifier::ResolveErrorDetail(errCode, currentContext_.tableName, detailCode, msg);
    SetTaskErrorInfo(cloudTaskInfos_[currentContext_.currentTaskId], errCode, msg,
        StampStageFromNotifierLocked(detailCode));
    cloudTaskInfos_[currentContext_.currentTaskId].tempErrCode = errCode;
}

int CloudSyncer::DoDownloadInner(CloudSyncer::TaskId taskId, SyncParam &param, bool isFirstDownload)
{
    // Query data by batch until reaching end and not more data need to be download
    int ret = PreCheck(taskId, param.info.tableName);
    if (ret != E_OK) {
        return ret;
    }
    int expiredCursorCount = 0;
    uint64_t loopCount = 0;
    do {
        ret = DownloadOneBatch(taskId, param, isFirstDownload);
        if (ret == -E_EXPIRED_CURSOR) {
            expiredCursorCount++;
            if (expiredCursorCount > MAX_EXPIRED_CURSOR_COUNT) {
                LOGE("[CloudSyncer] Table[%s] too much expired cursor count[%d]",
                    DBCommon::StringMiddleMasking(param.info.tableName).c_str(), expiredCursorCount);
                return ret;
            }
            param.isLastBatch = false;
            ret = DoUpdateExpiredCursor(taskId, param.info.tableName, param.cloudWaterMark);
        }
        if (ret != E_OK) {
            return ret;
        }
        loopCount++;
        if (loopCount > MAX_DOWNLOAD_LOOP_TIMES && (loopCount % WARNING_DOWNLOAD_PERIOD == 0)) {
            LOGW("[CloudSyncer] Table[%s] download too much times, current[%" PRIu64 "]",
                DBCommon::StringMiddleMasking(param.info.tableName).c_str(), loopCount);
        }
    } while (!param.isLastBatch);
    return E_OK;
}

int CloudSyncer::DoUpdateExpiredCursor(TaskId taskId, const std::string &table, std::string &newCursor)
{
    LOGI("[CloudSyncer] Update expired cursor now, table[%s]", DBCommon::StringMiddleMasking(table).c_str());
    if (storageProxy_ == nullptr) {
        LOGE("[CloudSyncer] storage is nullptr when update expired cursor");
        return -E_INTERNAL_ERROR;
    }
    SyncParam param;
    param.tableName = table;
    if (isKvScene_) {
        return UpdateCloudMarkAndCleanExpiredCursor(param, newCursor);
    }
    auto errCode = storageProxy_->GetCloudGidCursor(param.tableName, param.cloudWaterMark);
    if (errCode != E_OK) {
        return errCode;
    }
    ErrorDetail externalDetail;
    errCode = DoUpdatePotentialCursorIfNeed(param.tableName, externalDetail);
    if (errCode != E_OK) {
        SetTaskFailed(taskId, errCode, externalDetail.errorMessage, externalDetail.detailCode, table);
        return errCode;
    }
    errCode = DoQueryAllGid(taskId, std::move(param));
    if (errCode != E_OK) {
        return errCode;
    }
    return UpdateCloudMarkAndCleanExpiredCursor(param, newCursor);
}

int CloudSyncer::DoQueryAllGid(TaskId taskId, SyncParam &&param)
{
    uint64_t count = 0;
    int errCode = storageProxy_->GetGidRecordCount(param.tableName, count);
    if (errCode != E_OK) {
        return errCode;
    }
    int retryCount = 0;
    do {
        if (count == 0) {
            LOGI("[CloudSyncer] Skip query[%s] all gid by not exists gid record",
                DBCommon::StringMiddleMasking(param.tableName).c_str());
            break;
        }
        param.downloadData.data.clear();
        int ret = DownloadOneBatchGID(taskId, param);
        if (ret == -E_EXPIRED_CURSOR && retryCount < MAX_EXPIRED_CURSOR_COUNT) {
            retryCount++;
            param.cloudWaterMark = "";
            errCode = DropTempTable(param.tableName);
            if (errCode != E_OK) {
                LOGE("[CloudSyncer] drop temp table failed after download gid: %d", errCode);
                return errCode;
            }
            errCode = SaveGIDCursor(param);
            if (errCode != E_OK) {
                LOGE("[CloudSyncer] save gid cursor failed after download gid: %d", errCode);
                return errCode;
            }
            continue;
        }
        if (ret != E_OK) {
            return ret;
        }
    } while (!param.isLastBatch);
    if (count == 0) {
        errCode = DropTempTable(param.tableName);
    } else {
        std::pair<bool, bool> isNeedDeleted = {IsModeForcePush(taskId), IsModeForcePull(taskId)};
        errCode = storageProxy_->DeleteCloudNoneExistRecord(param.tableName, isNeedDeleted);
        if (errCode != E_OK) {
            return errCode;
        }
    }
    return errCode;
}

int CloudSyncer::DoUpdatePotentialCursorIfNeed(const std::string &table, ErrorDetail &errorDetail)
{
    std::string backupCursor;
    auto errCode = storageProxy_->GetBackupCloudCursor(table, backupCursor);
    if (errCode != E_OK) {
        return errCode;
    }
    if (!backupCursor.empty()) {
        LOGI("[CloudSyncer] Table[%s] already exist backup cursor", DBCommon::StringMiddleMasking(table).c_str());
        return E_OK;
    }
    std::tie(errCode, backupCursor) = cloudDB_.GetEmptyCursor(table, errorDetail);
    if (errCode != E_OK) {
        return errCode;
    }
    return storageProxy_->PutBackupCloudCursor(table, backupCursor);
}

int CloudSyncer::DownloadOneBatchGID(TaskId taskId, SyncParam &param)
{
    int ret = CheckTaskIdValid(taskId);
    if (ret != E_OK) {
        return ret;
    }
    ErrorDetail externalDetail;
    ret = DownloadGIDFromCloud(param, externalDetail);
    if (ret != E_OK) {
        // EXPIRED_CURSOR is retried by DoQueryAllGid, do not fail the task here
        if (ret != -E_EXPIRED_CURSOR) {
            // carry this call's external detail into the task-level error, otherwise the
            // internal CLOUD_ERROR composed at task level overwrites it in the final callback
            SetTaskFailed(taskId, ret, externalDetail.errorMessage, externalDetail.detailCode,
                param.tableName);
        }
        return ret;
    }
    ret = SaveGIDRecord(param);
    if (ret != E_OK) {
        return ret;
    }
    return SaveGIDCursor(param);
}

int CloudSyncer::UpdateCloudMarkAndCleanExpiredCursor(SyncParam &param, std::string &newCursor)
{
    int errCode = storageProxy_->GetBackupCloudCursor(param.tableName, newCursor);
    if (errCode != E_OK) {
        return errCode;
    }
    errCode = storageProxy_->CleanCloudInfo(param.tableName);
    if (errCode != E_OK) {
        return errCode;
    }
    return storageProxy_->SetCloudWaterMark(param.tableName, newCursor);
}

int CloudSyncer::DownloadGIDFromCloud(SyncParam &param, ErrorDetail &externalDetail)
{
    VBucket extend;
    extend[CloudDbConstant::CURSOR_FIELD] = param.cloudWaterMark;
    int errCode = cloudDB_.QueryAllGid(param.tableName, extend, param.downloadData.data, externalDetail);
    if (errCode == -E_QUERY_END) {
        errCode = E_OK;
        param.isLastBatch = true;
    }
    CloudSyncUtils::FillCloudErrorActionFromExtend(param.downloadData.data, param.info);
    FillCloudErrorInfoFromProxy(errCode, externalDetail, param.info);
    if (errCode != E_OK) {
        LOGE("[CloudSyncer] Query cloud gid failed[%d]", errCode);
    } else if (!param.downloadData.data.empty()) {
        const auto &record = param.downloadData.data[param.downloadData.data.size() - 1u];
        auto iter = record.find(CloudDbConstant::CURSOR_FIELD);
        if (iter == record.end()) {
            LOGE("[CloudSyncer] Cloud gid record no exist cursor");
            return -E_CLOUD_ERROR;
        }
        auto cursor = std::get_if<std::string>(&iter->second);
        if (cursor == nullptr) {
            LOGE("[CloudSyncer] Cloud gid record cursor is no str, type[%zu]", iter->second.index());
            return -E_CLOUD_ERROR;
        }
        if (cursor->size() > static_cast<size_t>(INT32_MAX)) {
            LOGE("[CloudSyncer] Cloud gid record cursor len over max limit, size[%zu]", cursor->size());
            return -E_CLOUD_ERROR;
        }
        param.cloudWaterMark = *cursor;
    }
    return errCode;
}

int CloudSyncer::SaveGIDRecord(SyncParam &param)
{
    return storageProxy_->PutCloudGid(param.tableName, param.downloadData.data);
}

int CloudSyncer::SaveGIDCursor(SyncParam &param)
{
    return storageProxy_->PutCloudGidCursor(param.tableName, param.cloudWaterMark);
}

int CloudSyncer::DropTempTable(const std::string &tableName)
{
    return storageProxy_->DropTempTable(tableName);
}

int CloudSyncer::GetTableNameAndCheck(const std::string &tableName, std::string &table)
{
    std::lock_guard<std::mutex> autoLock(dataLock_);
    if (currentContext_.processRecorder == nullptr) {
        LOGE("[CloudSyncer] process recorder of current context is nullptr.");
        return -E_INTERNAL_ERROR;
    }
    if (currentContext_.processRecorder->IsDownloadFinish(currentContext_.currentUserIndex, tableName)) {
        return -E_FINISHED;
    }
    LOGI("[CloudSyncer] try download table, %s", DBCommon::StringMiddleMaskingWithLen(tableName).c_str());
    currentContext_.tableName = tableName;
    table = currentContext_.tableName;
    return E_OK;
}

int CloudSyncer::DoFullDownloadAssetsInSync()
{
    auto manager = RuntimeContext::GetInstance()->GetAssetsDownloadManager();
    auto [errCode, listener] = manager->BeginDownloadWithListener(nullptr, nullptr);
    if (errCode != E_OK) {
        LOGW("[CloudSyncer] BeginDownloadWithListener failed in sync, errCode=%d", errCode);
        return errCode;
    }
    ResFinalizer finalizer([manager]() {
        manager->FinishDownload();
    });
    errCode = DoBackgroundDownloadAssets(false);
    if (errCode != E_OK) {
        LOGE("[CloudSyncer] do full download assets in sync failed, %d", errCode);
        return errCode;
    }
    return E_OK;
}

int CloudSyncer::StopSyncTask(const std::function<int(void)> &removeFunc, int errCode,
    ProcessNotifier::StopSource source)
{
    if (errCode == -E_TASK_INTERRUPTED) {
        ErrorDetail externalDetail;
        int ret = cloudDB_.StopCloudSync(externalDetail);
        if (ret != E_OK) {
            LOGE("[CloudSyncer] stop cloud sync failed errCode: %d, detailCode %u.",
                ret, externalDetail.detailCode);
            return ret;
        }
    }
    hasKvRemoveTask = true;
    CloudSyncer::TaskId currentTask;
    CloudSyncer::TaskId asyncCurrentTask;
    {
        // stop task if exist
        std::lock_guard<std::mutex> autoLock(dataLock_);
        currentTask = currentContext_.currentTaskId;
        asyncCurrentTask = asyncTaskId_;
    }
    if (currentTask != INVALID_TASK_ID || asyncCurrentTask != INVALID_TASK_ID) {
        StopAllTasks(errCode, source);
    }
    errCode = E_OK;
    if (removeFunc != nullptr) {
        std::lock_guard<std::mutex> lock(syncMutex_);
        errCode = removeFunc();
    }
    hasKvRemoveTask = false;
    if (errCode != E_OK) {
        LOGE("[CloudSyncer] removeFunc execute failed errCode: %d.", errCode);
        return errCode;
    }

    return errCode;
}

bool CloudSyncer::IsCurrentSkipDownloadAssets()
{
    return storageProxy_ == nullptr ? false : storageProxy_->IsSkipDownloadAssets();
}

int CloudSyncer::TagDownloadAssetsWithPolicy(const Key &hashKey, size_t idx, SyncParam &param,
    const DataInfo &dataInfo, VBucket &localAssetInfo)
{
    AssetConflictPolicy policy = GetAssetConflictPolicy();
    bool isAssetLocked = param.downloadData.opType[idx] == OpType::LOCKED_NOT_HANDLE;
    // Whether to process cloud record
    if (policy != AssetConflictPolicy::CONFLICT_POLICY_DEFAULT && IsCurrentPushOnlyTask() && !isAssetLocked) {
        CloudSyncTagAssets::MergeAssetWithId(param.downloadData.data[idx], localAssetInfo);
        return E_OK;
    }
    OpType opType = param.downloadData.opType[idx];
    // only cloud insert or update local should tag with policy
    if (opType != OpType::INSERT && opType != OpType::UPDATE &&
        policy == AssetConflictPolicy::CONFLICT_POLICY_TEMP_PATH) {
        return TagDownloadAssets(hashKey, idx, param, dataInfo, localAssetInfo);
    }
    AssetRecordInfo info = {IsCurrentSkipDownloadAssets(), idx, hashKey, dataInfo,
        GetCurrentAssetFields()};
    switch (policy) {
        case AssetConflictPolicy::CONFLICT_POLICY_TIME_FIRST:
            return CloudSyncTagAssets::TagDownloadAssetsTimeFirst(info, param, localAssetInfo);
        case AssetConflictPolicy::CONFLICT_POLICY_TEMP_PATH:
            return CloudSyncTagAssets::TagDownloadAssetsTempPath(info, param, localAssetInfo);
        case AssetConflictPolicy::CONFLICT_POLICY_DEFAULT:
        default:
            return TagDownloadAssets(hashKey, idx, param, dataInfo, localAssetInfo);
    };
}

std::vector<Field> CloudSyncer::GetCurrentAssetFields()
{
    std::lock_guard<std::mutex> autoLock(dataLock_);
    return currentContext_.assetFields[currentContext_.tableName];
}

AssetConflictPolicy CloudSyncer::GetAssetConflictPolicy(bool isCheckTask)
{
    if (isCheckTask && !IsCurrentMergeDataTask()) {
        return AssetConflictPolicy::CONFLICT_POLICY_DEFAULT;
    }
    return storageProxy_ == nullptr ? AssetConflictPolicy::CONFLICT_POLICY_DEFAULT :
        storageProxy_->GetAssetConflictPolicy();
}

int CloudSyncer::UpdateAssetStatus(const std::string &table, std::vector<VBucket> &assetInfo)
{
    for (auto &item : assetInfo) {
        auto ret = storageProxy_->UpdateAssetStatusForAssetOnly(table, item);
        if (ret != E_OK) {
            LOGE("[CloudSyncer] Cannot save asset data due to error code %d", ret);
            return ret;
        }
    }
    return E_OK;
}

int CloudSyncer::IsNeedDownload(const std::string &tableName, const std::string &previousCloudWaterMark,
    bool &isNeedDownload)
{
    isNeedDownload = false;
    int errCode = cloudDB_.HasCloudUpdate(tableName, previousCloudWaterMark, isNeedDownload);
    if (errCode != E_OK) {
        LOGE("[CloudSyncer] check IsNeedDownload failed for table %s, errCode=%d",
            DBCommon::StringMiddleMaskingWithLen(tableName).c_str(), errCode);
    }
    return errCode;
}

bool CloudSyncer::IsUploadOnlyTask(TaskId taskId)
{
    std::lock_guard<std::mutex> autoLock(dataLock_);
    auto iter = cloudTaskInfos_.find(taskId);
    if (iter == cloudTaskInfos_.end()) {
        return false;
    }
    return iter->second.queryMode == QueryMode::UPLOAD_ONLY;
}

bool CloudSyncer::IsCurrentPushOnlyTask()
{
    std::lock_guard<std::mutex> autoLock(dataLock_);
    auto iter = cloudTaskInfos_.find(currentContext_.currentTaskId);
    if (iter == cloudTaskInfos_.end()) {
        return false;
    }
    return iter->second.mode == SYNC_MODE_CLOUD_FORCE_PUSH;
}

bool CloudSyncer::IsCurrentMergeDataTask()
{
    std::lock_guard<std::mutex> autoLock(dataLock_);
    auto iter = cloudTaskInfos_.find(currentContext_.currentTaskId);
    if (iter == cloudTaskInfos_.end()) {
        return false;
    }
    return iter->second.mode == SYNC_MODE_CLOUD_MERGE;
}

int CloudSyncer::ResetCloudWaterMarkIfNeed(bool isFirstDownload)
{
    // only first download need to reset watermark
    if (!isFirstDownload) {
        return E_OK;
    }
    if (!IsCurrentNeedReset(true)) {
        return E_OK;
    }
    if (IsCurrentDownloadResetFinish()) {
        return E_OK;
    }
    std::string table;
    int ret = GetCurrentTableName(table);
    if (ret != E_OK) {
        LOGE("[CloudSyncer][ResetCloudWaterMarkIfNeed] Get table name failed %d", ret);
        return ret;
    }
    ret = CloudSyncUtils::ClearCloudWatermark({table}, storageProxy_);
    if (ret != E_OK) {
        return ret;
    }
    MarkCurrentDownloadResetFinish();
    return E_OK;
}

int CloudSyncer::ResetUploadStatusIfNeed()
{
    if (!IsCurrentNeedReset(false)) {
        return E_OK;
    }
    if (IsCurrentUploadResetFinish()) {
        return E_OK;
    }
    std::string table;
    int ret = GetCurrentTableName(table);
    if (ret != E_OK) {
        LOGE("[CloudSyncer][ResetUploadStatusIfNeed] Get table name failed %d", ret);
        return ret;
    }
    ret = storageProxy_->ResetUploadStatus(table);
    if (ret != E_OK) {
        return ret;
    }
    MarkCurrentUploadResetFinish();
    return ret;
}

bool CloudSyncer::IsCurrentNeedReset(bool isDownload)
{
    std::string table;
    {
        std::lock_guard<std::mutex> autoLock(dataLock_);
        auto iter = cloudTaskInfos_.find(currentContext_.currentTaskId);
        if (iter == cloudTaskInfos_.end()) {
            return false;
        }
        if (!iter->second.fullSync) {
            return false;
        }
        if (isDownload && iter->second.mode == SyncMode::SYNC_MODE_CLOUD_FORCE_PUSH) {
            return false;
        }
        table = currentContext_.tableName;
    }
    auto obj = GetQuerySyncObject(table);
    return !obj.IsContainQueryNodes();
}

bool CloudSyncer::IsCurrentDownloadResetFinish() const
{
    std::lock_guard<std::mutex> autoLock(dataLock_);
    return currentContext_.processRecorder->IsDownloadResetFinish(currentContext_.currentUserIndex,
        currentContext_.tableName);
}

bool CloudSyncer::IsCurrentUploadResetFinish() const
{
    std::lock_guard<std::mutex> autoLock(dataLock_);
    return currentContext_.processRecorder->IsUploadResetFinish(currentContext_.currentUserIndex,
        currentContext_.tableName);
}

void CloudSyncer::MarkCurrentDownloadResetFinish()
{
    std::lock_guard<std::mutex> autoLock(dataLock_);
    currentContext_.processRecorder->MarkDownloadResetFinish(currentContext_.currentUserIndex,
        currentContext_.tableName);
}

void CloudSyncer::MarkCurrentUploadResetFinish()
{
    std::lock_guard<std::mutex> autoLock(dataLock_);
    currentContext_.processRecorder->MarkUploadResetFinish(currentContext_.currentUserIndex,
        currentContext_.tableName);
}

/**
 * FillDupLocalPkToAssets will fill the dupLocalPkNames-based primary key values into the new slot of
 * assetsDownloadList by matching gid between downloadData and assetsDownloadList.
*/
int CloudSyncer::FillDupLocalPkToAssets(DownloadList &assetsDownloadList, const std::vector<VBucket> &downloadData,
    const std::vector<std::string> &dupLocalPkNames)
{
    if (dupLocalPkNames.empty() || assetsDownloadList.empty()) {
        return E_OK;
    }
    // 1. Build gid -> primary key values map from downloadData for efficient matching
    std::unordered_map<std::string, std::vector<Type>> gidToPkVals;
    for (const auto &datum : downloadData) {
        std::string gid;
        (void)CloudStorageUtils::GetValueFromVBucket<std::string>(CloudDbConstant::GID_FIELD, datum, gid);
        if (gid.empty()) {
            continue;
        }
        std::vector<Type> pkVals;
        pkVals.reserve(dupLocalPkNames.size());
        for (const auto &pkName : dupLocalPkNames) {
            Type val;
            if (!CloudStorageUtils::GetTypeCaseInsensitive(pkName, datum, val)) {
                LOGE("[CloudSyncer] skip missing pk col %s in downloadData,",
                    DBCommon::StringMiddleMasking(pkName).c_str());
                gid.clear();
                break;
            }
            pkVals.push_back(val);
        }
        if (!gid.empty()) {
            gidToPkVals.emplace(std::move(gid), std::move(pkVals));
        }
    }
    // 2. Fill the new slot of each asset unit by matching gid
    for (auto &unit : assetsDownloadList) {
        const std::string &assetGid = std::get<CloudSyncUtils::GID_INDEX>(unit);
        auto findIt = gidToPkVals.find(assetGid);
        if (findIt == gidToPkVals.end()) {
            LOGW("[CloudSyncer] FillDupLocalPkToAssets: asset gid not found in downloadData, skip.");
            continue; // keep empty vector for unmatched gid
        }
        std::get<CloudSyncUtils::DUP_LOCAL_PK_INDEX>(unit) = findIt->second;
    }
    return E_OK;
}

std::map<std::string, Assets> CloudSyncer::CollectLocalAssetsForDelete(const VBucket &localAssetInfo)
{
    std::map<std::string, Assets> assetsMap;
    for (const auto &field : GetCurrentAssetFields()) {
        Assets localAssets = AssetOperationUtils::GetAssets(field.colName, localAssetInfo);
        for (auto &asset : localAssets) {
            asset.flag = static_cast<uint32_t>(AssetOpType::DELETE);
            asset.status = static_cast<uint32_t>(AssetStatus::DOWNLOADING);
            assetsMap[field.colName].push_back(std::move(asset));
        }
    }
    return assetsMap;
}

int CloudSyncer::DownloadAssetsOneByOne(const InnerProcessInfo &info, DownloadItem &downloadItem,
    std::map<std::string, Assets> &downloadAssets, ErrorDetail &errorDetail)
{
    bool isSharedTable = false;
    int errCode = storageProxy_->IsSharedTable(info.tableName, isSharedTable);
    if (errCode != E_OK) {
        LOGE("[CloudSyncer] DownloadOneAssetRecord cannot judge the table is a shared table. %d", errCode);
        return errCode;
    }
    int transactionCode = E_OK;
    // shared table don't download, so just begin transaction once
    if (isSharedTable) {
        transactionCode = storageProxy_->StartTransaction(TransactType::IMMEDIATE);
    }
    if (transactionCode != E_OK) {
        LOGE("[CloudSyncer] begin transaction before download failed %d", transactionCode);
        return transactionCode;
    }
    errCode = DownloadAssetsOneByOneInner(isSharedTable, info, downloadItem, downloadAssets, errorDetail);
    if (isSharedTable) {
        transactionCode = storageProxy_->Commit();
        if (transactionCode != E_OK) {
            LOGW("[CloudSyncer] commit transaction after download failed %d", transactionCode);
        }
    }
    return (errCode == E_OK) ? transactionCode : errCode;
}

} // namespace DistributedDB
