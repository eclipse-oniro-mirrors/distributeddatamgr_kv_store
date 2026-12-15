/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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

#include "cloud_custom_pull_strategy.h"
#include "cloud/cloud_db_constant.h"
#include "db_common.h"

namespace DistributedDB {
OpType CloudCustomPullStrategy::TagSyncDataStatus(const DataStatusInfo &statusInfo, const LogInfo &localInfo,
    const VBucket &localData, const LogInfo &cloudInfo, VBucket &cloudData) const
{
    std::weak_ptr<ICloudConflictHandler> handler;
    {
        std::lock_guard<std::mutex> autoLock(handlerMutex_);
        handler = conflictHandler_;
    }
    auto conflictHandler = handler.lock();
    if (conflictHandler == nullptr) {
        LOGW("[CloudCustomPullStrategy] Tag data status without conflict handler");
        return OpType::NOT_HANDLE;
    }
    VBucket upsert;
    auto ret = conflictHandler->HandleConflict(statusInfo.table, localData, cloudData, upsert);
    if (ret != ConflictRet::NOT_HANDLE) {
        for (const auto &[key, value] : upsert) {
            if (DBCommon::IsPrefix(key, CloudDbConstant::EXTEND_PREFIX)) {
                continue;
            }
            cloudData.insert_or_assign(key, value);
        }
        return ConvertToOpType(statusInfo, localInfo, cloudInfo, upsert, ret);
    }
    if (IsDelete(cloudInfo)) {
        return OpType::CLEAR_GID;
    }
    if (!(IsDelete(localInfo) && localInfo.cloudGid.empty()) &&
        (localInfo.cloudGid.empty() || IsLogNeedUpdate(cloudInfo, localInfo))) {
        return OpType::ONLY_UPDATE_GID;
    }
    return OpType::NOT_HANDLE;
}

bool CloudCustomPullStrategy::JudgeUpdateCursor() const
{
    return true;
}

bool CloudCustomPullStrategy::JudgeUpload() const
{
    return false;
}

bool CloudCustomPullStrategy::JudgeLocker() const
{
    return false;
}

bool CloudCustomPullStrategy::JudgeQueryLocalData() const
{
    return true;
}

void CloudCustomPullStrategy::SetCloudConflictHandler(const std::weak_ptr<ICloudConflictHandler> &handler)
{
    std::lock_guard<std::mutex> autoLock(handlerMutex_);
    conflictHandler_ = handler;
}

OpType CloudCustomPullStrategy::ConvertToOpType(const DataStatusInfo &statusInfo, const LogInfo &localInfo,
    const LogInfo &cloudInfo, const VBucket &upsert, ConflictRet conflictRet)
{
    bool isLocalExist = statusInfo.isExistInLocal && !IsDelete(localInfo) && !IsArchived(localInfo);
    switch (conflictRet) {
        case ConflictRet::UPSERT:
            if (IsDelete(cloudInfo) && upsert.empty()) {
                return OpType::CLEAR_GID;
            }
            return isLocalExist ? OpType::UPDATE : OpType::INSERT;
        case ConflictRet::INTEGRATE:
            if (IsDelete(cloudInfo) && upsert.empty()) {
                return OpType::CLEAR_GID;
            }
            return isLocalExist ? OpType::INTEGRATE : (IsDelete(cloudInfo) ? OpType::NOT_HANDLE : OpType::INSERT);
        case ConflictRet::DELETE:
            return isLocalExist ? OpType::DELETE : OpType::CLEAR_GID;
        default:
            LOGW("[CloudCustomPullStrategy] Unknown conflict ret %d", static_cast<int>(conflictRet));
            return OpType::NOT_HANDLE;
    }
}
} // DistributedDB