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

#include "singlekvstoreadvanced_fuzzer.h"

#include <string>
#include <sys/stat.h>
#include <vector>

#include "distributed_kv_data_manager.h"
#include "fuzzer/FuzzedDataProvider.h"
#include "fuzzer_init.h"
#include "store_errno.h"
#include "types.h"

using namespace OHOS;
using namespace OHOS::DistributedKv;

namespace OHOS {
static std::shared_ptr<SingleKvStore> singleKvStore_ = nullptr;
AppId appId = { "singlekvstorefuzzertest" };
StoreId storeId = { "fuzzer_single" };

/*
 * Covers:
 *   single_store_impl.cpp  GetStoreId()  L84-L87  : returns StoreId{storeId_}
 *                          GetSubUser()  L89-L92  : returns subUser_
 */
void GetStoreIdAndSubUserFuzz(FuzzedDataProvider &provider)
{
    InitKvstoreFuzzer fuzzer;
    fuzzer.SetUpTestCase(appId, storeId, KvStoreType::SINGLE_VERSION, singleKvStore_);
    if (singleKvStore_ == nullptr) {
        fuzzer.TearDown(appId, storeId);
        return;
    }

    // GetStoreId (L84-L87): returns the storeId_ member as StoreId struct
    StoreId sid = singleKvStore_->GetStoreId();
    (void)sid;

    // GetSubUser (L89-L92): returns the subUser_ member (default 0 in test setup)
    int32_t subUser = singleKvStore_->GetSubUser();
    (void)subUser;

    fuzzer.TearDown(appId, storeId);
}

/*
 * Covers:
 *   single_store_impl.cpp  GetDeviceEntries(device, entries) L469-L508:
 *
 *     Case 1: empty device string (L476-L479)
 *       → INVALID_ARGUMENT early return
 *
 *     Case 2: fuzz-derived non-empty device (L480-L508)
 *       → DevManager::GetInstance().GetUnEncryptedUuid() fetch (L484)
 *       → device != uuid path: dbStore_->GetDeviceEntries(device, dbEntries) (L489)
 *       → entries conversion loop (L492-L499)
 *       → NOT_FOUND → SUCCESS promotion (L502-L503)
 *
 *     Case 3: Put some data first so GetDeviceEntries has a chance to find entries
 */
void GetDeviceEntriesFuzz(FuzzedDataProvider &provider)
{
    InitKvstoreFuzzer fuzzer;
    fuzzer.SetUpTestCase(appId, storeId, KvStoreType::SINGLE_VERSION, singleKvStore_);
    if (singleKvStore_ == nullptr) {
        fuzzer.TearDown(appId, storeId);
        return;
    }

    std::string skey = provider.ConsumeRandomLengthString();
    std::string svalue = provider.ConsumeRandomLengthString();
    singleKvStore_->Put(skey.empty() ? "dev_key" : skey, svalue.empty() ? "dev_val" : svalue);

    std::vector<Entry> entries;

    // Case 1: empty device → INVALID_ARGUMENT (L476-L479)
    singleKvStore_->GetDeviceEntries(std::string(""), entries);

    // Case 2: fuzz-derived device id (exercises L480-L508 main path)
    std::string device = provider.ConsumeRandomLengthString();
    singleKvStore_->GetDeviceEntries(device.empty() ? "fuzz_device_id" : device, entries);

    // Case 3: another fuzz-derived device to widen coverage of the conversion loop
    std::string device2 = provider.ConsumeRandomLengthString();
    singleKvStore_->GetDeviceEntries(device2.empty() ? "fuzz_device_id_2" : device2, entries);

    singleKvStore_->Delete(skey.empty() ? "dev_key" : skey);
    fuzzer.TearDown(appId, storeId);
}

/*
 * Covers:
 *   single_store_impl.cpp  CloudSync(async) L635-L657:
 *
 *     L638-L640: KVDBServiceClient::GetInstance() nullptr check → SERVER_UNAVAILABLE
 *     L642-L647: serviceAgent nullptr check → ILLEGAL_STATE
 *     L648-L651: StoreUtil::GenSequenceId() + AddCloudSyncCallback + service->CloudSync
 *     L652-L655: on failure → DeleteCloudSyncCallback
 *
 * The AsyncDetail callback is a std::function<void(ProgressDetail&&)>.
 * In the fuzz environment the service is likely unavailable, so the SERVER_UNAVAILABLE
 * or ILLEGAL_STATE path will be exercised. The callback itself is still constructed and
 * passed, exercising the function object path.
 */
void CloudSyncFuzz(FuzzedDataProvider &provider)
{
    InitKvstoreFuzzer fuzzer;
    fuzzer.SetUpTestCase(appId, storeId, KvStoreType::SINGLE_VERSION, singleKvStore_);
    if (singleKvStore_ == nullptr) {
        fuzzer.TearDown(appId, storeId);
        return;
    }

    // Build a concrete AsyncDetail (std::function<void(ProgressDetail&&)>)
    int32_t capturedProgress = provider.ConsumeIntegral<int32_t>();
    AsyncDetail async = [capturedProgress](ProgressDetail &&detail) {
        (void)capturedProgress;
        (void)detail;
    };

    // CloudSync with a valid callback: exercises L635-L657
    singleKvStore_->CloudSync(async);

    // CloudSync with a null callback (nullptr AsyncDetail)
    AsyncDetail nullAsync = nullptr;
    singleKvStore_->CloudSync(nullAsync);

    fuzzer.TearDown(appId, storeId);
}

/*
 * Covers:
 *   single_store_impl.cpp  SetConfig(storeConfig) L999-L1006:
 *
 *     L1001-L1003: KVDBServiceClient::GetInstance() nullptr check → SERVER_UNAVAILABLE
 *     L1005:       service->SetConfig({appId_}, {storeId_}, storeConfig)
 *
 * StoreConfig contains a CloudConfig{enableCloud, autoSync}.
 * Both bool fields are varied to exercise different config states.
 */
void SetConfigFuzz(FuzzedDataProvider &provider)
{
    InitKvstoreFuzzer fuzzer;
    fuzzer.SetUpTestCase(appId, storeId, KvStoreType::SINGLE_VERSION, singleKvStore_);
    if (singleKvStore_ == nullptr) {
        fuzzer.TearDown(appId, storeId);
        return;
    }

    // Config 1: enableCloud=true, autoSync=true
    StoreConfig config1;
    config1.cloudConfig.enableCloud = true;
    config1.cloudConfig.autoSync = true;
    singleKvStore_->SetConfig(config1);

    // Config 2: enableCloud=true, autoSync=false
    StoreConfig config2;
    config2.cloudConfig.enableCloud = true;
    config2.cloudConfig.autoSync = false;
    singleKvStore_->SetConfig(config2);

    // Config 3: enableCloud=false, autoSync=false (default / cloud disabled)
    StoreConfig config3;
    config3.cloudConfig.enableCloud = false;
    config3.cloudConfig.autoSync = false;
    singleKvStore_->SetConfig(config3);

    // Config 4: fields driven by fuzz data
    StoreConfig config4;
    config4.cloudConfig.enableCloud = provider.ConsumeBool();
    config4.cloudConfig.autoSync = provider.ConsumeBool();
    singleKvStore_->SetConfig(config4);

    fuzzer.TearDown(appId, storeId);
}

/*
 * Covers:
 *   single_store_impl.cpp  SetIdentifier(accountId, appId, storeId, tagretDev) L1090-L1105:
 *
 *     L1093-L1097: rwMutex_ lock + dbStore_ nullptr check → ALREADY_CLOSED
 *     L1098:       DistributedDB::KvStoreDelegateManager::GetKvStoreIdentifier(accountId, appId, storeId)
 *                  → computes a deterministic hash-based identifier string
 *     L1099:       dbStore_->SetEqualIdentifier(syncIdentifier, tagretDev)
 *     L1100-L1103: ConvertStatus + error logging on failure
 *
 *   single_store_impl.cpp  IsRebuild() L1107-L1116:
 *
 *     L1109-L1112: rwMutex_ lock + dbStore_ nullptr check → false
 *     L1114:       dbStore_->GetDatabaseStatus()
 *     L1115:       returns databaseStatus.isRebuild
 */
void SetIdentifierAndIsRebuildFuzz(FuzzedDataProvider &provider)
{
    InitKvstoreFuzzer fuzzer;
    fuzzer.SetUpTestCase(appId, storeId, KvStoreType::SINGLE_VERSION, singleKvStore_);
    if (singleKvStore_ == nullptr) {
        fuzzer.TearDown(appId, storeId);
        return;
    }

    // SetIdentifier: fuzz-derived accountId, appId, storeId and target device list
    std::string accountId = provider.ConsumeRandomLengthString();
    std::string fuzzAppId = provider.ConsumeRandomLengthString();
    std::string fuzzStoreId = provider.ConsumeRandomLengthString();
    std::string dev1 = provider.ConsumeRandomLengthString();
    std::string dev2 = provider.ConsumeRandomLengthString();
    std::vector<std::string> targetDevs = { dev1, dev2 };

    // Normal call: exercises GetKvStoreIdentifier + SetEqualIdentifier path (L1098-L1103)
    singleKvStore_->SetIdentifier(
        accountId.empty() ? "fuzz_account" : accountId,
        fuzzAppId.empty() ? "fuzz_app" : fuzzAppId,
        fuzzStoreId.empty() ? "fuzz_store" : fuzzStoreId,
        targetDevs);

    // SetIdentifier with empty target device list (exercises SetEqualIdentifier with empty devs)
    singleKvStore_->SetIdentifier(
        accountId.empty() ? "fuzz_account" : accountId,
        fuzzAppId.empty() ? "fuzz_app" : fuzzAppId,
        fuzzStoreId.empty() ? "fuzz_store" : fuzzStoreId,
        {});

    // IsRebuild: exercises GetDatabaseStatus().isRebuild (L1107-L1116)
    bool rebuilt = singleKvStore_->IsRebuild();
    (void)rebuilt;

    fuzzer.TearDown(appId, storeId);
}
} // namespace OHOS

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Run your code on data */
    FuzzedDataProvider provider(data, size);
    OHOS::GetStoreIdAndSubUserFuzz(provider);
    OHOS::GetDeviceEntriesFuzz(provider);
    OHOS::CloudSyncFuzz(provider);
    OHOS::SetConfigFuzz(provider);
    OHOS::SetIdentifierAndIsRebuildFuzz(provider);
    return 0;
}
