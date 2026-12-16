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

#include "single_store_decorator.h"

#include "store_result_set_decorator.h"

namespace OHOS::DistributedKv {

SingleStoreDecorator::SingleStoreDecorator(
    std::shared_ptr<DBStore> dbStore, const AppId &appId, const Options &options, const Convertor &cvt)
    : SingleStoreImpl(dbStore, appId, options, cvt), dbDir_(options.GetDatabaseDir())
{
#ifdef KV_FAULT_INJECTION_ENABLE
    injector_ = std::make_shared<KvFaultInjector>(dbDir_, dbStore->GetStoreId());
#else
    (void)dbStore;
#endif
}

Status SingleStoreDecorator::Put(const Key &key, const Value &value)
{
    KV_FAULT_INJECT_HIT(injector_, PUT, "Put", Status::DATA_CORRUPTED)
    return SingleStoreImpl::Put(key, value);
}

Status SingleStoreDecorator::PutBatch(const std::vector<Entry> &entries)
{
    KV_FAULT_INJECT_HIT(injector_, PUT, "PutBatch", Status::DATA_CORRUPTED)
    return SingleStoreImpl::PutBatch(entries);
}

Status SingleStoreDecorator::Delete(const Key &key)
{
    KV_FAULT_INJECT_HIT(injector_, DELETE, "Delete", Status::DATA_CORRUPTED)
    return SingleStoreImpl::Delete(key);
}

Status SingleStoreDecorator::DeleteBatch(const std::vector<Key> &keys)
{
    KV_FAULT_INJECT_HIT(injector_, DELETE, "DeleteBatch", Status::DATA_CORRUPTED)
    return SingleStoreImpl::DeleteBatch(keys);
}

Status SingleStoreDecorator::Get(const Key &key, Value &value)
{
    KV_FAULT_INJECT_HIT(injector_, GET, "Get", Status::DATA_CORRUPTED)
    return SingleStoreImpl::Get(key, value);
}

Status SingleStoreDecorator::GetEntries(const Key &prefix, std::vector<Entry> &entries) const
{
    KV_FAULT_INJECT_HIT(injector_, GET_ENTRIES, "GetEntries", Status::DATA_CORRUPTED)
    return SingleStoreImpl::GetEntries(prefix, entries);
}

Status SingleStoreDecorator::GetEntries(const DataQuery &query, std::vector<Entry> &entries) const
{
    KV_FAULT_INJECT_HIT(injector_, GET_ENTRIES, "GetEntries", Status::DATA_CORRUPTED)
    return SingleStoreImpl::GetEntries(query, entries);
}

Status SingleStoreDecorator::GetDeviceEntries(const std::string &device, std::vector<Entry> &entries) const
{
    KV_FAULT_INJECT_HIT(injector_, GET_ENTRIES, "GetDeviceEntries", Status::DATA_CORRUPTED)
    return SingleStoreImpl::GetDeviceEntries(device, entries);
}

Status SingleStoreDecorator::GetCount(const DataQuery &query, int &count) const
{
    KV_FAULT_INJECT_HIT(injector_, GET_ENTRIES, "GetCount", Status::DATA_CORRUPTED)
    return SingleStoreImpl::GetCount(query, count);
}

Status SingleStoreDecorator::GetResultSet(const Key &prefix, std::shared_ptr<ResultSet> &resultSet) const
{
    KV_FAULT_INJECT_HIT(injector_, GET_RESULT_SET, "GetResultSet", Status::DATA_CORRUPTED)
    auto status = SingleStoreImpl::GetResultSet(prefix, resultSet);
    KV_FAULT_INJECT_WRAP(resultSet, injector_)
    return status;
}

Status SingleStoreDecorator::GetResultSet(const DataQuery &query, std::shared_ptr<ResultSet> &resultSet) const
{
    KV_FAULT_INJECT_HIT(injector_, GET_RESULT_SET, "GetResultSet", Status::DATA_CORRUPTED)
    auto status = SingleStoreImpl::GetResultSet(query, resultSet);
    KV_FAULT_INJECT_WRAP(resultSet, injector_)
    return status;
}

Status SingleStoreDecorator::StartTransaction()
{
    KV_FAULT_INJECT_HIT(injector_, TRANSACTION, "StartTransaction", Status::DATA_CORRUPTED)
    return SingleStoreImpl::StartTransaction();
}

Status SingleStoreDecorator::Commit()
{
    KV_FAULT_INJECT_HIT(injector_, TRANSACTION, "Commit", Status::DATA_CORRUPTED)
    return SingleStoreImpl::Commit();
}

Status SingleStoreDecorator::Rollback()
{
    KV_FAULT_INJECT_HIT(injector_, TRANSACTION, "Rollback", Status::DATA_CORRUPTED)
    return SingleStoreImpl::Rollback();
}

Status SingleStoreDecorator::CloseResultSet(std::shared_ptr<ResultSet> &resultSet)
{
    KV_FAULT_INJECT_METHOD(injector_, "CloseResultSet", Status::DATA_CORRUPTED)
    return SingleStoreImpl::CloseResultSet(resultSet);
}

Status SingleStoreDecorator::Backup(const std::string &file, const std::string &baseDir)
{
    KV_FAULT_INJECT_METHOD(injector_, "Backup", Status::DATA_CORRUPTED)
    return SingleStoreImpl::Backup(file, baseDir);
}

Status SingleStoreDecorator::Restore(const std::string &file, const std::string &baseDir)
{
    KV_FAULT_INJECT_METHOD(injector_, "Restore", Status::DATA_CORRUPTED)
    return SingleStoreImpl::Restore(file, baseDir);
}

Status SingleStoreDecorator::DeleteBackup(const std::vector<std::string> &files, const std::string &baseDir,
    std::map<std::string, DistributedKv::Status> &status)
{
    KV_FAULT_INJECT_METHOD(injector_, "DeleteBackup", Status::DATA_CORRUPTED)
    return SingleStoreImpl::DeleteBackup(files, baseDir, status);
}

}
