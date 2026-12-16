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

#ifndef OHOS_DISTRIBUTED_DATA_FRAMEWORKS_KVDB_SINGLE_STORE_DECORATOR_H
#define OHOS_DISTRIBUTED_DATA_FRAMEWORKS_KVDB_SINGLE_STORE_DECORATOR_H

#include <memory>
#include <string>

#include "kv_fault_injector.h"
#include "single_store_impl.h"

namespace OHOS::DistributedKv {

class SingleStoreDecorator final : public SingleStoreImpl {
public:
    SingleStoreDecorator(std::shared_ptr<DBStore> dbStore, const AppId &appId, const Options &options,
        const Convertor &cvt);
    ~SingleStoreDecorator() override = default;

    Status Put(const Key &key, const Value &value) override;
    Status PutBatch(const std::vector<Entry> &entries) override;
    Status Delete(const Key &key) override;
    Status DeleteBatch(const std::vector<Key> &keys) override;
    Status Get(const Key &key, Value &value) override;
    Status GetEntries(const Key &prefix, std::vector<Entry> &entries) const override;
    Status GetEntries(const DataQuery &query, std::vector<Entry> &entries) const override;
    Status GetDeviceEntries(const std::string &device, std::vector<Entry> &entries) const override;
    Status GetCount(const DataQuery &query, int &count) const override;
    Status GetResultSet(const Key &prefix, std::shared_ptr<ResultSet> &resultSet) const override;
    Status GetResultSet(const DataQuery &query, std::shared_ptr<ResultSet> &resultSet) const override;
    Status StartTransaction() override;
    Status Commit() override;
    Status Rollback() override;

    Status CloseResultSet(std::shared_ptr<ResultSet> &resultSet) override;
    Status Backup(const std::string &file, const std::string &baseDir) override;
    Status Restore(const std::string &file, const std::string &baseDir) override;
    Status DeleteBackup(const std::vector<std::string> &files, const std::string &baseDir,
        std::map<std::string, DistributedKv::Status> &status) override;

private:
    [[maybe_unused]] std::string dbDir_;
    [[maybe_unused]] std::shared_ptr<KvFaultInjector> injector_;
};

}

#endif
