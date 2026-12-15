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

#ifndef OHOS_DISTRIBUTED_DATA_FUZZTEST_COMMON_SCHEMA_FUZZER_UTIL_H
#define OHOS_DISTRIBUTED_DATA_FUZZTEST_COMMON_SCHEMA_FUZZER_UTIL_H

#include <memory>
#include <string>
#include <vector>

#include "distributed_kv_data_manager.h"
#include "fuzzer/FuzzedDataProvider.h"

namespace OHOS {
namespace DistributedKv {
/*
 * Opens a kvstore that carries a schema (fields: name/age/score/flag), so that
 * field based DataQuery predicates and transaction interfaces can take effect.
 */
class SchemaKvstoreFuzzer {
public:
    SchemaKvstoreFuzzer() {}
    ~SchemaKvstoreFuzzer() {}
    void SetUpTestCase(const AppId &appId, const StoreId &storeId, KvStoreType type,
        std::shared_ptr<SingleKvStore> &kvStore);
    void TearDown(const AppId &appId, const StoreId &storeId);

    static std::string BuildValue(FuzzedDataProvider &provider);
    static void PrepareEntries(FuzzedDataProvider &provider, const std::shared_ptr<SingleKvStore> &kvStore,
        std::vector<Key> &keys);
    static void BuildQuery(FuzzedDataProvider &provider, DataQuery &query);
    static void ExecuteQuery(const std::shared_ptr<SingleKvStore> &kvStore, const DataQuery &query);

private:
    Options options_;
    DistributedKvDataManager manager_;
};
} // namespace DistributedKv
} // namespace OHOS
#endif // OHOS_DISTRIBUTED_DATA_FUZZTEST_COMMON_SCHEMA_FUZZER_UTIL_H
