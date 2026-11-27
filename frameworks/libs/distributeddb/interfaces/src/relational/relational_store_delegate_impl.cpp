/*
 * Copyright (c) 2021 Huawei Device Co., Ltd.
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
#ifdef RELATIONAL_STORE
#include "relational_store_delegate_impl.h"

#include "db_common.h"
#include "db_errno.h"
#include "dfx_helper.h"
#include "cloud/cloud_db_constant.h"
#include "kv_store_errno.h"
#include "log_print.h"
#include "param_check_utils.h"
#include "relational_store_changed_data_impl.h"
#include "relational_store_instance.h"
#include "sync_operation.h"

namespace DistributedDB {
RelationalStoreDelegateImpl::RelationalStoreDelegateImpl(RelationalStoreConnection *conn, const std::string &path)
    : conn_(conn),
      storePath_(path)
{}

RelationalStoreDelegateImpl::~RelationalStoreDelegateImpl()
{
    if (!releaseFlag_) {
        LOGF("[RDBDelegate] Can't release directly");
        return;
    }

    conn_ = nullptr;
}

DBStatus RelationalStoreDelegateImpl::RemoveDeviceDataInner(const std::string &device, ClearMode mode)
{
    if (mode >= BUTT || mode < 0) {
        LOGE("Invalid mode for Remove device data, %d.", INVALID_ARGS);
        return INVALID_ARGS;
    }
    if (mode == DEFAULT) {
#ifdef USE_DISTRIBUTEDDB_DEVICE
        return RemoveDeviceData(device, "");
#else
        return OK;
#endif
    }
    if (conn_ == nullptr) {
        LOGE("[RDBDelegate] Invalid connection for operation!");
        return DB_ERROR;
    }

#ifdef USE_DISTRIBUTEDDB_CLOUD
    int errCode = conn_->DoClean(mode, {});
    if (errCode != E_OK) {
        LOGE("[RDBDelegate] remove device cloud data failed:%d", errCode);
        return TransferDBErrno(errCode);
    }
    return OK;
#else
    return OK;
#endif
}

DBStatus RelationalStoreDelegateImpl::RemoveDeviceTableDataInner(const ClearDeviceDataOption &option)
{
    if (conn_ == nullptr) {
        LOGE("[RDBDelegate] invalid connection for RemoveDeviceData!");
        return DB_ERROR;
    }
    if (option.mode >= BUTT || option.mode < 0) {
        LOGE("[RDBDelegate] invalid mode for Remove device data, %d.", option.mode);
        return INVALID_ARGS;
    }
    if (option.mode == ClearMode::DEFAULT || option.mode == ClearMode::CLEAR_SHARED_TABLE) {
        LOGE("[RDBDelegate] not Support mode for Remove device data, %d.", option.mode);
        return NOT_SUPPORT;
    }
#ifdef USE_DISTRIBUTEDDB_CLOUD
    int errCode = conn_->DoClean(option.mode, option.tableList);
    if (errCode != E_OK) {
        LOGE("[RDBDelegate] remove device cloud data failed: %d", errCode);
        return TransferDBErrno(errCode);
    }
    return OK;
#endif
    return NOT_SUPPORT;
}

DBStatus RelationalStoreDelegateImpl::CreateDistributedTableInner(const std::string &tableName, TableSyncType type)
{
    LOGI("[RDBDelegate] Create distributed table for [%s length[%u]], type[%d]",
        DBCommon::StringMiddleMasking(tableName).c_str(), tableName.length(), static_cast<int>(type));
    std::string tag = std::string("[RDBDelegate] create distributed table for [")
        .append(DBCommon::StringMiddleMaskingWithLen(tableName)).append("]");
    auto helper = DFXHelper::GetCostTimeHelper(tag);
    if (!ParamCheckUtils::CheckRelationalTableName(tableName)) {
        LOGE("[RDBDelegate] Invalid table name.");
        return INVALID_ARGS;
    }

    if (!(type == DEVICE_COOPERATION || type == CLOUD_COOPERATION)) {
        LOGE("[RDBDelegate] Invalid table sync type.");
        return INVALID_ARGS;
    }

    if (type == DEVICE_COOPERATION) {
#ifndef USE_DISTRIBUTEDDB_DEVICE
        return OK;
#endif
    }

    if (type == CLOUD_COOPERATION) {
#ifndef USE_DISTRIBUTEDDB_CLOUD
        return OK;
#endif
    }

    if (conn_ == nullptr) {
        LOGE("[RDBDelegate] Invalid connection for operation!");
        return DB_ERROR;
    }

    int errCode = conn_->CreateDistributedTable(tableName, type, false);
    if (errCode != E_OK) {
        LOGE("[RDBDelegate] Create Distributed table failed:%d", errCode);
        return TransferDBErrno(errCode);
    }
    return OK;
}

#ifdef USE_DISTRIBUTEDDB_DEVICE
DBStatus RelationalStoreDelegateImpl::Sync(const std::vector<std::string> &devices, SyncMode mode,
    const Query &query, const SyncStatusCallback &onComplete, bool wait)
{
    if (conn_ == nullptr) {
        LOGE("Invalid connection for operation!");
        return DB_ERROR;
    }

    if (mode > SYNC_MODE_PUSH_PULL) {
        LOGE("not support other mode");
        return NOT_SUPPORT;
    }

    if (!DBCommon::CheckQueryWithoutMultiTable(query)) {
        LOGE("not support query with tables");
        return NOT_SUPPORT;
    }
    RelationalStoreConnection::SyncInfo syncInfo{devices, mode,
        [this, onComplete](const std::map<std::string, std::vector<TableStatus>> &devicesStatus) {
            OnSyncComplete(devicesStatus, onComplete);
        }, query, wait};
    int errCode = conn_->SyncToDevice(syncInfo);
    if (errCode != E_OK) {
        LOGW("[RDBDelegate] sync data to device failed:%d", errCode);
        return TransferDBErrno(errCode);
    }
    return OK;
}

DBStatus RelationalStoreDelegateImpl::RemoveDeviceData(const std::string &device, const std::string &tableName)
{
    if (conn_ == nullptr) {
        LOGE("Invalid connection for operation!");
        return DB_ERROR;
    }

    if (device.empty() || device.length() > DBConstant::MAX_DEV_LENGTH ||
        !ParamCheckUtils::CheckRelationalTableName(tableName)) {
        LOGE("[RDBDelegate] Remove device data with invalid device name or table name.");
        return INVALID_ARGS;
    }

    int errCode = conn_->RemoveDeviceData(device, tableName);
    if (errCode != E_OK) {
        LOGW("[RDBDelegate] remove device data failed:%d", errCode);
        return TransferDBErrno(errCode);
    }
    return OK;
}

DBStatus RelationalStoreDelegateImpl::RemoveDeviceData()
{
    if (conn_ == nullptr) {
        LOGE("Invalid connection for operation!");
        return DB_ERROR;
    }

    int errCode = conn_->RemoveDeviceData();
    if (errCode != E_OK) {
        LOGW("[RDBDelegate] remove device data failed:%d", errCode);
        return TransferDBErrno(errCode);
    }
    return OK;
}

DBStatus RelationalStoreDelegateImpl::RemoteQuery(const std::string &device, const RemoteCondition &condition,
    uint64_t timeout, std::shared_ptr<ResultSet> &result)
{
    if (conn_ == nullptr) {
        LOGE("Invalid connection for operation!");
        return DB_ERROR;
    }
    int errCode = conn_->RemoteQuery(device, condition, timeout, result);
    if (errCode != E_OK) {
        LOGW("[RDBDelegate] remote query failed:%d", errCode);
        result = nullptr;
        return TransferDBErrno(errCode);
    }
    return OK;
}

DBStatus RelationalStoreDelegateImpl::RemoveExceptDeviceData(
    const std::map<std::string, std::vector<std::string>> &tableMap, int64_t &changedRows)
{
    changedRows = 0;
    if (conn_ == nullptr) {
        LOGE("[RDBDelegate][RemoveExceptDeviceData] Invalid connection for operation!");
        return DB_ERROR;
    }
    int errCode = E_OK;
    std::map<std::string, std::vector<std::string>> filterTableMap = tableMap;
    errCode = ParamCheckUtils::FilterTableRemoveMap(filterTableMap);
    if (errCode != E_OK) {
        return TransferDBErrno(errCode);
    }

    std::string userId;
    std::string appId;
    std::string storeId;
    errCode = conn_->GetStoreInfo(userId, appId, storeId);
    if (errCode != E_OK) {
        LOGE("[RDBDelegate] Get storeInfo failed %d when set cloud conflict handle", errCode);
        return TransferDBErrno(errCode);
    }
    errCode = conn_->RemoveExceptDeviceData(filterTableMap, changedRows);
    LOGI("[RDBDelegate] appId:%s storeId:%s RemoveExceptDeviceData errCode[%d]",
        DBCommon::StringMiddleMaskingWithLen(appId).c_str(), DBCommon::StringMiddleMaskingWithLen(storeId).c_str(),
        errCode);
    return TransferDBErrno(errCode);
}
#endif

DBStatus RelationalStoreDelegateImpl::Close()
{
    if (conn_ == nullptr) {
        return OK;
    }

    int errCode = RelationalStoreInstance::ReleaseDataBaseConnection(conn_);
    if (errCode == -E_BUSY) {
        LOGW("[RDBDelegate] busy for close");
        return BUSY;
    }
    if (errCode != E_OK) {
        LOGE("Release db connection error:%d", errCode);
        return TransferDBErrno(errCode);
    }

    LOGI("[RDBDelegate] Close");
    conn_ = nullptr;
    return OK;
}

void RelationalStoreDelegateImpl::SetReleaseFlag(bool flag)
{
    releaseFlag_ = flag;
}

void RelationalStoreDelegateImpl::OnSyncComplete(const std::map<std::string, std::vector<TableStatus>> &devicesStatus,
    const SyncStatusCallback &onComplete)
{
    std::map<std::string, std::vector<TableStatus>> res;
    for (const auto &[device, tablesStatus] : devicesStatus) {
        for (const auto &tableStatus : tablesStatus) {
            TableStatus table;
            table.tableName = tableStatus.tableName;
            table.status = SyncOperation::DBStatusTrans(tableStatus.status);
            res[device].push_back(table);
        }
    }
    if (onComplete) {
        onComplete(res);
    }
}

DBStatus RelationalStoreDelegateImpl::RegisterObserver(StoreObserver *observer)
{
    if (observer == nullptr) {
        return INVALID_ARGS;
    }
    if (conn_ == nullptr) {
        return DB_ERROR;
    }
    std::string userId;
    std::string appId;
    std::string storeId;
    int errCode = conn_->GetStoreInfo(userId, appId, storeId);
    if (errCode != E_OK) {
        return DB_ERROR;
    }
    errCode = conn_->RegisterObserverAction(observer, [observer, userId, appId, storeId](
        const std::string &changedDevice, ChangedData &&changedData, bool isChangedData, Origin origin) {
        if (isChangedData && observer != nullptr) {
            observer->OnChange(origin, changedDevice, std::move(changedData));
            LOGD("begin to observer on changed data");
            return;
        }
        RelationalStoreChangedDataImpl data(changedDevice);
        data.SetStoreProperty({userId, appId, storeId});
        if (observer != nullptr) {
            LOGD("begin to observer on changed, changedDevice=%s", STR_MASK(changedDevice));
            observer->OnChange(data);
        }
    });
    return TransferDBErrno(errCode);
}

#ifdef USE_DISTRIBUTEDDB_CLOUD
DBStatus RelationalStoreDelegateImpl::SetIAssetLoader(const std::shared_ptr<IAssetLoader> &loader)
{
    if (conn_ == nullptr || conn_->SetIAssetLoader(loader) != E_OK) {
        return DB_ERROR;
    }
    return OK;
}
#endif

DBStatus RelationalStoreDelegateImpl::UnRegisterObserver()
{
    if (conn_ == nullptr) {
        return DB_ERROR;
    }
    // unregister all observer of this delegate
    return TransferDBErrno(conn_->UnRegisterObserverAction(nullptr));
}

DBStatus RelationalStoreDelegateImpl::UnRegisterObserver(StoreObserver *observer)
{
    if (observer == nullptr) {
        return INVALID_ARGS;
    }
    if (conn_ == nullptr) {
        return DB_ERROR;
    }
    return TransferDBErrno(conn_->UnRegisterObserverAction(observer));
}

DBStatus RelationalStoreDelegateImpl::SetTrackerTable(const TrackerSchema &schema)
{
    LOGI("[RDBDelegate] create tracker table for [%s length[%u]]",
        DBCommon::StringMiddleMasking(schema.tableName).c_str(), schema.tableName.length());
    std::string tag = std::string("[RDBDelegate] create tracker table for [")
        .append(DBCommon::StringMiddleMaskingWithLen(schema.tableName)).append("]");
    auto helper = DFXHelper::GetCostTimeHelper(tag);
    if (conn_ == nullptr) {
        LOGE("[RDBDelegate] Invalid connection for operation!");
        return DB_ERROR;
    }
    if (schema.tableName.empty()) {
        LOGE("[RDBDelegate] tracker table is empty.");
        return INVALID_ARGS;
    }
    if (!ParamCheckUtils::CheckRelationalTableName(schema.tableName)) {
        LOGE("[RDBDelegate] Invalid tracker table name.");
        return INVALID_ARGS;
    }
    int errCode = conn_->SetTrackerTable(schema);
    if (errCode != E_OK) {
        if (errCode == -E_WITH_INVENTORY_DATA) {
            LOGI("[RDBDelegate] create tracker table for the first time.");
        } else {
            LOGE("[RDBDelegate] Set Subscribe table failed:%d", errCode);
        }
        return TransferDBErrno(errCode);
    }
    return OK;
}

DBStatus RelationalStoreDelegateImpl::ExecuteSql(const SqlCondition &condition, std::vector<VBucket> &records)
{
    if (conn_ == nullptr) {
        LOGE("[RDBDelegate] Invalid connection for operation!");
        return DB_ERROR;
    }
    int errCode = conn_->ExecuteSql(condition, records);
    if (errCode != E_OK) {
        LOGE("[RDBDelegate] execute sql failed:%d", errCode);
        return TransferDBErrno(errCode);
    }
    return OK;
}

#ifdef USE_DISTRIBUTEDDB_CLOUD
DBStatus RelationalStoreDelegateImpl::QuerySubscribeOutput(
    const DBSubscribeCursor &cursorIn, DBSubscribeCursor &cursorOut, std::vector<VBucket> &dataOut)
{
    if (conn_ == nullptr) {
        LOGE("[RDBDelegate] Invalid connection for operation!");
        return DB_ERROR;
    }
    if (!dataOut.empty()) {
        LOGE("[RDBDelegate] dataOut is not empty!");
        return INVALID_ARGS;
    }
    int errCode = conn_->QuerySubscribeOutput(cursorIn, cursorOut, dataOut);
    if (errCode != E_OK && errCode != -E_SUBSCRIBE_QUERY_END) {
        LOGE("[RDBDelegate] Query Subscribe failed:%d, cIn=%" PRId64 ", cOut=%" PRId64,
            errCode, cursorIn.cursor, cursorOut.cursor);
        return TransferDBErrno(errCode);
    }
    LOGI("[RDBDelegate] Query Subscribe, cIn=%" PRId64 ", cOut=%" PRId64 ", size=%zu",
        cursorIn.cursor, cursorOut.cursor, dataOut.size());
    return TransferDBErrno(errCode);
}

DBStatus RelationalStoreDelegateImpl::SetReference(const std::vector<TableReferenceProperty> &tableReferenceProperty)
{
    if (conn_ == nullptr) {
        LOGE("[RelationalStore SetReference] Invalid connection for operation!");
        return DB_ERROR;
    }
    if (!ParamCheckUtils::CheckTableReference(tableReferenceProperty)) {
        return INVALID_ARGS;
    }
    int errCode = conn_->SetReference(tableReferenceProperty);
    if (errCode != E_OK) {
        if (errCode != -E_TABLE_REFERENCE_CHANGED) {
            LOGE("[RelationalStore] SetReference failed:%d", errCode);
        } else {
            LOGI("[RelationalStore] reference changed");
        }
        return TransferDBErrno(errCode);
    }
    LOGI("[RDBDelegate] SetReference success");
    return OK;
}

DBStatus RelationalStoreDelegateImpl::UpsertData(const std::string &tableName, const std::vector<VBucket> &records,
    RecordStatus status)
{
    if (conn_ == nullptr) {
        LOGE("[RDBDelegate] Invalid connection for operation!");
        return DB_ERROR;
    }
    int errCode = conn_->UpsertData(status, tableName, records);
    if (errCode != E_OK) {
        LOGE("[RDBDelegate] Upsert data failed:%d", errCode);
        return TransferDBErrno(errCode);
    }
    LOGI("[RDBDelegate] Upsert data success");
    return OK;
}
#endif

DBStatus RelationalStoreDelegateImpl::CleanTrackerData(const std::string &tableName, int64_t cursor)
{
    if (conn_ == nullptr) {
        LOGE("[RDBDelegate] Invalid connection for operation!");
        return DB_ERROR;
    }
    int errCode = conn_->CleanTrackerData(tableName, cursor);
    if (errCode != E_OK) {
        LOGE("[RDBDelegate] clean tracker data failed:%d", errCode);
        return TransferDBErrno(errCode);
    }
    LOGI("[RDBDelegate] CleanTrackerData success");
    return OK;
}

DBStatus RelationalStoreDelegateImpl::Pragma(PragmaCmd cmd, PragmaData &pragmaData)
{
    if (cmd != PragmaCmd::LOGIC_DELETE_SYNC_DATA && cmd != LOGIC_DELETE_DEVICE_SYNC_DATA) {
        return NOT_SUPPORT;
    }
    if (conn_ == nullptr) {
        LOGE("[RDBDelegate] Invalid connection for operation!");
        return DB_ERROR;
    }
    int errCode = conn_->Pragma(cmd, pragmaData);
    if (errCode != E_OK) {
        LOGE("[RDBDelegate] Pragma failed:%d", errCode);
        return TransferDBErrno(errCode);
    }
    LOGI("[RDBDelegate] Pragma success");
    return OK;
}

#ifdef USE_DISTRIBUTEDDB_CLOUD
DBStatus RelationalStoreDelegateImpl::Sync(const std::vector<std::string> &devices, SyncMode mode, const Query &query,
    const SyncProcessCallback &onProcess, int64_t waitTime)
{
    CloudSyncOption option;
    option.devices = devices;
    option.mode = mode;
    option.query = query;
    option.waitTime = waitTime;
    return Sync(option, onProcess);
}

DBStatus RelationalStoreDelegateImpl::SetCloudDB(const std::shared_ptr<ICloudDb> &cloudDb)
{
    if (conn_ == nullptr || conn_->SetCloudDB(cloudDb) != E_OK) {
        return DB_ERROR;
    }
    return OK;
}

DBStatus RelationalStoreDelegateImpl::SetCloudDbSchema(const DataBaseSchema &schema)
{
    DataBaseSchema cloudSchema = schema;
    if (!ParamCheckUtils::CheckSharedTableName(cloudSchema)) {
        LOGE("[RDBDelegate] SharedTableName check failed!");
        return INVALID_ARGS;
    }
    if (conn_ == nullptr) {
        return DB_ERROR;
    }
    // create shared table and set cloud db schema
    int errorCode = conn_->PrepareAndSetCloudDbSchema(cloudSchema);
    if (errorCode != E_OK) {
        LOGE("[RDBDelegate] set cloud schema failed!");
    }
    return TransferDBErrno(errorCode);
}

DBStatus RelationalStoreDelegateImpl::Sync(const CloudSyncOption &option, const SyncProcessCallback &onProcess)
{
    uint64_t taskId = 0;
    return Sync(option, onProcess, taskId);
}

DBStatus RelationalStoreDelegateImpl::SetCloudSyncConfig(const CloudSyncConfig &config)
{
    if (conn_ == nullptr) {
        LOGE("[RDBDelegate] Invalid connection for SetCloudSyncConfig!");
        return DB_ERROR;
    }
    if (!DBCommon::CheckCloudSyncConfigValid(config)) {
        return INVALID_ARGS;
    }
    int errCode = conn_->SetCloudSyncConfig(config);
    if (errCode != E_OK) {
        LOGE("[RDBDelegate] SetCloudSyncConfig failed:%d", errCode);
        return TransferDBErrno(errCode);
    }
    LOGI("[RDBDelegate] SetCloudSyncConfig success");
    return OK;
}

DBStatus RelationalStoreDelegateImpl::Sync(const CloudSyncOption &option, const SyncProcessCallback &onProcess,
    uint64_t taskId)
{
    if (conn_ == nullptr) {
        LOGE("[RDBDelegate] Invalid connection for sync!");
        return DB_ERROR;
    }
    int errCode = conn_->Sync(option, onProcess, taskId);
    if (errCode != E_OK) {
        LOGE("[RDBDelegate] Cloud sync failed:%d", errCode);
        return TransferDBErrno(errCode);
    }
    return OK;
}

SyncProcess RelationalStoreDelegateImpl::GetCloudTaskStatus(uint64_t taskId)
{
    SyncProcess syncProcess;
    if (conn_ == nullptr) {
        LOGE("[RDBDelegate] Invalid connection for getting cloud task status!");
        syncProcess.errCode = DB_ERROR;
        return syncProcess;
    }
    return conn_->GetCloudTaskStatus(taskId);
}

int32_t RelationalStoreDelegateImpl::GetCloudSyncTaskCount()
{
    if (conn_ == nullptr) {
        LOGE("[RDBDelegate] Invalid connection for operation!");
        return -1;
    }
    int32_t count = conn_->GetCloudSyncTaskCount();
    if (count == -1) {
        LOGE("[RDBDelegate] Failed to get cloud sync task count.");
    }
    return count;
}

DBStatus RelationalStoreDelegateImpl::ClearMetaData(const ClearMetaDataOption &option)
{
    if (option.mode >= ClearMetaDataMode::BUTT) {
        LOGE("[RDBDelegate] Invalid mode for clear meta data.");
        return INVALID_ARGS;
    }

    if (option.mode == ClearMetaDataMode::CLOUD_WATERMARK) {
        return ClearWatermark(option);
    }
    return OK;
}

DBStatus RelationalStoreDelegateImpl::ClearWatermark(const ClearMetaDataOption &option)
{
    if (!option.tableNameList.empty()) {
        LOGE("[RDBDelegate] Clearing watermark of specific tables is not supported yet!");
        return NOT_SUPPORT;
    }

    if (conn_ == nullptr) {
        LOGE("[RDBDelegate] Invalid connection for clear water mark!");
        return DB_ERROR;
    }

    int errCode = conn_->ClearCloudWatermark(option.tableNameList);
    if (errCode != E_OK) {
        LOGE("[RDBDelegate] clear cloud water mark failed:%d", errCode);
        return TransferDBErrno(errCode);
    }
    return OK;
}

DBStatus RelationalStoreDelegateImpl::SetCloudConflictHandler(const std::shared_ptr<ICloudConflictHandler> &handler)
{
    if (conn_ == nullptr) {
        LOGE("[RDBDelegate] Invalid connection for set cloud conflict handle");
        return DB_ERROR;
    }
    std::string userId;
    std::string appId;
    std::string storeId;
    int errCode = conn_->GetStoreInfo(userId, appId, storeId);
    if (errCode != E_OK) {
        LOGE("[RDBDelegate] Get storeInfo failed %d when set cloud conflict handle", errCode);
        return TransferDBErrno(errCode);
    }
    errCode = conn_->SetCloudConflictHandler(handler);
    LOGI("[RDBDelegate] appId:%s storeId:%s SetCloudConflictHandle errCode[%d]",
        DBCommon::StringMiddleMaskingWithLen(appId).c_str(), DBCommon::StringMiddleMaskingWithLen(storeId).c_str(),
        errCode);
    return TransferDBErrno(errCode);
}

DBStatus RelationalStoreDelegateImpl::RegisterAssetDownloadFailCallback(
    const AssetDownloadFailCallback &callback)
{
    if (conn_ == nullptr) {
        LOGE("[RDBDelegate] Invalid connection for register asset download fail callback!");
        return DB_ERROR;
    }
    int errCode = conn_->RegisterAssetDownloadFailCallback(callback);
    if (errCode != E_OK) {
        LOGE("[RDBDelegate] Register asset download fail callback failed:%d", errCode);
    }
    return TransferDBErrno(errCode);
}

std::pair<DBStatus, int32_t> RelationalStoreDelegateImpl::GetDownloadingAssetsCount()
{
    if (conn_ == nullptr) {
        LOGE("[RDBDelegate] Invalid connection for sync!");
        return {DB_ERROR, 0};
    }
    int32_t count = 0;
    int errCode = conn_->GetDownloadingAssetsCount(count);
    if (errCode != E_OK) {
        LOGE("[RDBDelegate] get downloading assets count failed:%d", errCode);
    }
    return {TransferDBErrno(errCode), count};
}
#endif

#ifdef USE_DISTRIBUTEDDB_DEVICE
DBStatus RelationalStoreDelegateImpl::SetStoreConfig(const StoreConfig &config)
{
    if (!config.tableMode.has_value()) {
        return OK;
    }
    if (conn_ == nullptr) {
        LOGE("[RDBDelegate] Invalid connection for set store config.");
        return DB_ERROR;
    }
    int errCode = conn_->SetTableMode(config.tableMode.value());
    if (errCode != E_OK) {
        LOGE("[RDBDelegate] set store config failed:%d", errCode);
        return TransferDBErrno(errCode);
    }
    return OK;
}

DBStatus RelationalStoreDelegateImpl::OperateDataStatus(uint32_t dataOperator)
{
    if (conn_ == nullptr) {
        LOGE("[RDBDelegate] Invalid connection for operate data status.");
        return DB_ERROR;
    }
    int errCode = conn_->OperateDataStatus(dataOperator);
    if (errCode != E_OK) {
        LOGE("[RDBDelegate] operate data failed:%d op:%" PRIu32, errCode, dataOperator);
        return TransferDBErrno(errCode);
    }
    return OK;
}

int32_t RelationalStoreDelegateImpl::GetDeviceSyncTaskCount()
{
    if (conn_ == nullptr) {
        LOGW("[RDBDelegate] Invalid connection for get device sync task count.");
        return 0;
    }
    int32_t count = conn_->GetDeviceSyncTaskCount();
    LOGI("[RDBDelegate] Get device sync task count %" PRId32, count);
    return count;
}

DBStatus RelationalStoreDelegateImpl::SetProperty(const Property &property)
{
    if (conn_ == nullptr) {
        LOGE("[RDBDelegate] Invalid connection for set property.");
        return DB_ERROR;
    }
    return TransferDBErrno(conn_->SetProperty(property));
}

DBStatus RelationalStoreDelegateImpl::SetDistributedSchema(const DistributedSchema &schema, bool isForceUpgrade)
{
    if (conn_ == nullptr) {
        LOGE("Invalid connection for setting db schema!");
        return DB_ERROR;
    }

    if (ParamCheckUtils::IsSchemaTablesEmpty(schema)) {
        LOGE("Schema tables are empty when setting db schema!");
        return SCHEMA_MISMATCH;
    }

    if (ParamCheckUtils::IsSchemaSyncPoliciesInvalid(schema)) {
        LOGE("Schema tableSyncPolicies are invalid when setting db schema!");
        return SCHEMA_MISMATCH;
    }
    std::string userId;
    std::string appId;
    std::string storeId;
    int errCode = conn_->GetStoreInfo(userId, appId, storeId);
    if (errCode != E_OK) {
        LOGW("Get storeInfo failed %d when setting db schema", errCode);
        return TransferDBErrno(errCode);
    }
    errCode = conn_->SetDistributedDbSchema(schema, isForceUpgrade);
    LOGI("%s %s SetDistributedSchema errCode:%d, force upgrade: %d",
        DBCommon::StringMiddleMasking(appId).c_str(), DBCommon::StringMiddleMasking(storeId).c_str(), errCode,
        isForceUpgrade);
    return TransferDBErrno(errCode);
}
#endif

#ifdef USE_DISTRIBUTEDDB_CLOUD
DBStatus RelationalStoreDelegateImpl::StopTask(TaskType type)
{
    LOGW("[RDBDelegate] Stop task by user, type: %u", type);
    if (conn_ == nullptr) {
        LOGE("[RDBDelegate] Invalid connection for stop task.");
        return DB_ERROR;
    }
    std::string userId;
    std::string appId;
    std::string storeId;
    int errCode = conn_->GetStoreInfo(userId, appId, storeId);
    if (errCode != E_OK) {
        LOGE("[RDBDelegate] Get storeInfo failed %d when stop task", errCode);
        return TransferDBErrno(errCode);
    }
    errCode = conn_->StopTask(type);
    LOGI("[RDBDelegate][StopTask] appId:%s, storeId:%s, taskType: %u, errCode:%d",
        DBCommon::StringMiddleMaskingWithLen(appId).c_str(), DBCommon::StringMiddleMaskingWithLen(storeId).c_str(),
        type, errCode);
    return TransferDBErrno(errCode);
}

DBStatus RelationalStoreDelegateImpl::SetBinlogEnabled(bool enabled, const std::string &binlogDirPath)
{
    if (conn_ == nullptr) {
        LOGE("[RDBDelegate] Invalid connection for SetBinlogEnabled!");
        return DB_ERROR;
    }
    int errCode = conn_->SetBinlogEnabled(enabled, binlogDirPath);
    if (errCode != E_OK) {
        LOGE("[RDBDelegate] SetBinlogEnabled failed:%d", errCode);
        return TransferDBErrno(errCode);
    }
    LOGI("[RDBDelegate] SetBinlogEnabled:%d, dir:%s", enabled,
        DBCommon::StringMiddleMasking(binlogDirPath).c_str());
    return OK;
}

DBStatus RelationalStoreDelegateImpl::SetSubscribeCursor(const DBSubscribeCursor &cursorIn)
{
    if (conn_ == nullptr) {
        LOGE("[RDBDelegate] Invalid connection for SetSubscribeCursor!");
        return DB_ERROR;
    }

    int errCode = conn_->SetSubscribeCursor(cursorIn);
    if (errCode != E_OK) {
        LOGE("[RDBDelegate] SetSubscribeCursor failed:%d", errCode);
        return TransferDBErrno(errCode);
    }

    LOGI("[RDBDelegate] SetSubscribeCursor success, queryType=%d, cursor=%llu",
        static_cast<int>(cursorIn.queryType), cursorIn.cursor);
    return OK;
}

DBStatus RelationalStoreDelegateImpl::SetSubscribeSchema(const SubscribeSchema &schema)
{
    if (conn_ == nullptr) {
        LOGE("[RDBDelegate][SetSubscribeSchema] Invalid connection");
        return DB_ERROR;
    }

    int errCode = conn_->SetSubscribeSchema(schema);
    LOGI("[RDBDelegate] Set subscribe schema res: %d", errCode);
    return TransferDBErrno(errCode);
}

DBStatus RelationalStoreDelegateImpl::SetTrackerMatrixInfo(const MatrixFileInfo &info)
{
    if (conn_ == nullptr) {
        LOGE("[RDBDelegate][SetTrackerMatrixInfo] Invalid connection");
        return DB_ERROR;
    }

    int errCode = conn_->SetTrackerMatrixInfo(info);
    LOGI("[RDBDelegate] Set tracker matrix info res: %d", errCode);
    return TransferDBErrno(errCode);
}
#endif
} // namespace DistributedDB
#endif