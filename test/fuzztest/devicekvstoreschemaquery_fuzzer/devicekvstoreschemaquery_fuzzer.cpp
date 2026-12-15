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

#include "devicekvstoreschemaquery_fuzzer.h"

#include <string>
#include <vector>

#include "distributed_kv_data_manager.h"
#include "fuzzer/FuzzedDataProvider.h"
#include "schema_fuzzer_util.h"
#include "store_errno.h"

using namespace OHOS;
using namespace OHOS::DistributedKv;

namespace OHOS {
static std::shared_ptr<SingleKvStore> deviceKvStore_ = nullptr;
AppId appId = { "devicekvstorefuzzertest" };
StoreId storeId = { "fuzzer_device_schema_query" };

void SchemaQueryFuzz(FuzzedDataProvider &provider)
{
    SchemaKvstoreFuzzer fuzzer;
    fuzzer.SetUpTestCase(appId, storeId, KvStoreType::DEVICE_COLLABORATION, deviceKvStore_);
    if (deviceKvStore_ == nullptr) {
        fuzzer.TearDown(appId, storeId);
        return;
    }
    std::vector<Key> keys;
    SchemaKvstoreFuzzer::PrepareEntries(provider, deviceKvStore_, keys);

    DataQuery query;
    SchemaKvstoreFuzzer::BuildQuery(provider, query);
    SchemaKvstoreFuzzer::ExecuteQuery(deviceKvStore_, query);

    query.Reset();
    SchemaKvstoreFuzzer::BuildQuery(provider, query);
    SchemaKvstoreFuzzer::ExecuteQuery(deviceKvStore_, query);

    deviceKvStore_->DeleteBatch(keys);
    fuzzer.TearDown(appId, storeId);
}
} // namespace OHOS

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    FuzzedDataProvider provider(data, size);
    OHOS::SchemaQueryFuzz(provider);
    return 0;
}
