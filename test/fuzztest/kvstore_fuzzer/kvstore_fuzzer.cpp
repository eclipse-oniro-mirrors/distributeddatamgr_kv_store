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

#include "kvstore_fuzzer.h"

#include <cstdlib>
#include <string>
#include <sys/stat.h>
#include <vector>

#include "fuzzer/FuzzedDataProvider.h"
#include "securec.h"

#include "distributed_kv_data_manager.h"
#include "distributed_kv_store_ffi.h"
#include "distributed_kv_store_utils.h"
#include "store_errno.h"

using namespace OHOS;
using namespace OHOS::DistributedKv;
using namespace OHOS::DistributedKVStore;

namespace OHOS {
namespace DistributedKVStore {

static std::shared_ptr<SingleKvStore> g_singleKvStore = nullptr;
static std::shared_ptr<ContextParam> g_contextParam = nullptr;
static DistributedKvDataManager g_manager;

static constexpr const char *APP_ID = "cjkvfuzzertest";
static constexpr const char *STORE_ID = "fuzzer_single";
static constexpr const char *BASE_DIR_PREFIX = "/data/service/el1/public/database/";

// Value type tags, aligned with TypeSymbol in distributed_kv_store_utils.h:
// STRING / INTEGER / FLOAT / BYTE_ARRAY / BOOLEAN / DOUBLE
static constexpr uint8_t MIN_TYPE_TAG = STRING;
static constexpr uint8_t MAX_TYPE_TAG = DOUBLE;
// Choice indexes for random numeric list types: INTEGER / FLOAT / DOUBLE
static constexpr uint8_t NUM_CHOICE_INTEGER = 0;
static constexpr uint8_t NUM_CHOICE_FLOAT = 1;
static constexpr uint8_t NUM_CHOICE_DOUBLE = 2;
static constexpr uint8_t NUM_CHOICE_MAX = NUM_CHOICE_DOUBLE;

// Limits for randomly generated data
static constexpr size_t MAX_VALUE_STR_LEN = 32;
static constexpr size_t MAX_ELEM_STR_LEN = 16;
static constexpr size_t MAX_KEY_STR_LEN = 8;
static constexpr size_t MAX_LIKE_STR_LEN = 8;
static constexpr size_t MAX_DEVICE_ID_LEN = 8;
static constexpr size_t MAX_KEY_PREFIX_LEN = 4;
static constexpr size_t MAX_BACKUP_FILE_LEN = 8;
static constexpr int64_t MAX_BYTE_ARRAY_LEN = 16;
static constexpr int64_t MIN_NUMBER_LIST_SIZE = 1;
static constexpr int64_t MAX_NUMBER_LIST_SIZE = 8;
static constexpr int64_t MIN_STR_LIST_SIZE = 1;
static constexpr int64_t MAX_STR_LIST_SIZE = 5;
static constexpr int64_t MIN_LABEL_LIST_SIZE = 0;
static constexpr int64_t MAX_LABEL_LIST_SIZE = 3;
static constexpr int64_t BACKUP_FILE_COUNT = 1;
static constexpr uint8_t MIN_BATCH_COUNT = 1;
static constexpr uint8_t MAX_BATCH_COUNT = 5;
static constexpr int32_t MAX_QUERY_LIMIT = 50;
static constexpr int32_t MOVE_STEP = 1;
static constexpr int32_t FIRST_POSITION = 0;

// ======================= Utility methods =======================

static char *AllocCString(const std::string &src)
{
    size_t len = src.size() + 1;
    char *buf = static_cast<char *>(malloc(len));
    if (buf == nullptr) {
        return nullptr;
    }
    if (memcpy_s(buf, len, src.c_str(), len) != EOK) {
        free(buf);
        return nullptr;
    }
    return buf;
}

static void FreeValueType(ValueType &v)
{
    if (v.tag == STRING && v.string != nullptr) {
        free(v.string);
        v.string = nullptr;
    }
    if (v.tag == BYTE_ARRAY && v.byteArray.head != nullptr) {
        free(v.byteArray.head);
        v.byteArray.head = nullptr;
        v.byteArray.size = 0;
    }
}

static void FreeCArrEntry(CArrEntry &arr)
{
    if (arr.head == nullptr || arr.size <= 0) {
        return;
    }
    for (int64_t i = 0; i < arr.size; ++i) {
        if (arr.head[i].key != nullptr) {
            free(arr.head[i].key);
        }
        FreeValueType(arr.head[i].value);
    }
    free(arr.head);
    arr.head = nullptr;
    arr.size = 0;
}

static void FreeCArrStr(CArrStr &arr)
{
    if (arr.head == nullptr || arr.size <= 0) {
        return;
    }
    for (int64_t i = 0; i < arr.size; ++i) {
        if (arr.head[i] != nullptr) {
            free(arr.head[i]);
        }
    }
    free(arr.head);
    arr.head = nullptr;
    arr.size = 0;
}

static void FreeCArrNumber(CArrNumber &arr)
{
    if (arr.intList != nullptr) {
        free(arr.intList);
        arr.intList = nullptr;
    }
    if (arr.floatList != nullptr) {
        free(arr.floatList);
        arr.floatList = nullptr;
    }
    if (arr.doubleList != nullptr) {
        free(arr.doubleList);
        arr.doubleList = nullptr;
    }
    arr.size = 0;
}

static void FreeCStringNum(CStringNum &c)
{
    if (c.headChar != nullptr) {
        for (int64_t i = 0; i < c.size; ++i) {
            if (c.headChar[i] != nullptr) {
                free(c.headChar[i]);
            }
        }
        free(c.headChar);
        c.headChar = nullptr;
    }
    if (c.headNum != nullptr) {
        free(c.headNum);
        c.headNum = nullptr;
    }
    c.size = 0;
}

// ======================= Random data generation =======================

static ValueType MakeRandomStringValue(FuzzedDataProvider &provider)
{
    ValueType v {};
    std::string s = provider.ConsumeRandomLengthString(MAX_VALUE_STR_LEN);
    v.string = AllocCString(s);
    v.tag = STRING;
    return v;
}

static ValueType MakeRandomByteArrayValue(FuzzedDataProvider &provider)
{
    ValueType v {};
    int64_t len = provider.ConsumeIntegralInRange<int64_t>(0, MAX_BYTE_ARRAY_LEN);
    if (len <= 0) {
        return v;
    }
    u_int8_t *buf = static_cast<u_int8_t *>(malloc(sizeof(u_int8_t) * len));
    if (buf == nullptr) {
        return v;
    }
    auto bytes = provider.ConsumeBytes<u_int8_t>(static_cast<size_t>(len));
    for (int64_t i = 0; i < len && i < static_cast<int64_t>(bytes.size()); ++i) {
        buf[i] = bytes[static_cast<size_t>(i)];
    }
    v.byteArray.head = buf;
    v.byteArray.size = len;
    v.tag = BYTE_ARRAY;
    return v;
}

static ValueType CreateRandomValue(FuzzedDataProvider &provider)
{
    ValueType v {};
    // Tags are defined in distributed_kv_store_utils.h: STRING / INTEGER / FLOAT /
    // BYTE_ARRAY / BOOLEAN / DOUBLE
    uint8_t choice = provider.ConsumeIntegralInRange<uint8_t>(MIN_TYPE_TAG, MAX_TYPE_TAG);
    switch (choice) {
        case STRING:
            v = MakeRandomStringValue(provider);
            break;
        case INTEGER:
            v.integer = provider.ConsumeIntegral<int32_t>();
            v.tag = INTEGER;
            break;
        case FLOAT:
            v.flo = provider.ConsumeFloatingPoint<float>();
            v.tag = FLOAT;
            break;
        case BYTE_ARRAY:
            v = MakeRandomByteArrayValue(provider);
            break;
        case BOOLEAN:
            v.boolean = provider.ConsumeBool();
            v.tag = BOOLEAN;
            break;
        case DOUBLE:
            v.dou = provider.ConsumeFloatingPoint<double>();
            v.tag = DOUBLE;
            break;
        default:
            break;
    }
    return v;
}

static CArrStr MakeRandomCArrStr(FuzzedDataProvider &provider, int64_t maxCount, int64_t minCount)
{
    CArrStr arr {};
    int64_t count = provider.ConsumeIntegralInRange<int64_t>(minCount, maxCount);
    if (count <= 0) {
        arr.size = 0;
        return arr;
    }
    arr.size = count;
    arr.head = static_cast<char **>(malloc(sizeof(char *) * count));
    if (arr.head == nullptr) {
        arr.size = 0;
        return arr;
    }
    for (int64_t i = 0; i < count; ++i) {
        std::string s = provider.ConsumeRandomLengthString(MAX_ELEM_STR_LEN);
        arr.head[i] = AllocCString(s);
    }
    return arr;
}

static int32_t *MakeRandomIntList(FuzzedDataProvider &provider, int64_t size)
{
    if (size <= 0) {
        return nullptr;
    }
    int32_t *list = static_cast<int32_t *>(malloc(sizeof(int32_t) * size));
    if (list == nullptr) {
        return nullptr;
    }
    for (int64_t i = 0; i < size; ++i) {
        list[i] = provider.ConsumeIntegral<int32_t>();
    }
    return list;
}

static float *MakeRandomFloatList(FuzzedDataProvider &provider, int64_t size)
{
    if (size <= 0) {
        return nullptr;
    }
    float *list = static_cast<float *>(malloc(sizeof(float) * size));
    if (list == nullptr) {
        return nullptr;
    }
    for (int64_t i = 0; i < size; ++i) {
        list[i] = provider.ConsumeFloatingPoint<float>();
    }
    return list;
}

static double *MakeRandomDoubleList(FuzzedDataProvider &provider, int64_t size)
{
    if (size <= 0) {
        return nullptr;
    }
    double *list = static_cast<double *>(malloc(sizeof(double) * size));
    if (list == nullptr) {
        return nullptr;
    }
    for (int64_t i = 0; i < size; ++i) {
        list[i] = provider.ConsumeFloatingPoint<double>();
    }
    return list;
}

static CArrNumber MakeRandomCArrNumber(FuzzedDataProvider &provider)
{
    CArrNumber arr {};
    arr.size = provider.ConsumeIntegralInRange<int64_t>(MIN_NUMBER_LIST_SIZE, MAX_NUMBER_LIST_SIZE);
    uint8_t tagChoice = provider.ConsumeIntegralInRange<uint8_t>(NUM_CHOICE_INTEGER, NUM_CHOICE_MAX);
    switch (tagChoice) {
        case NUM_CHOICE_INTEGER:
            arr.tag = INTEGER;
            arr.intList = MakeRandomIntList(provider, arr.size);
            break;
        case NUM_CHOICE_FLOAT:
            arr.tag = FLOAT;
            arr.floatList = MakeRandomFloatList(provider, arr.size);
            break;
        case NUM_CHOICE_DOUBLE:
            arr.tag = DOUBLE;
            arr.doubleList = MakeRandomDoubleList(provider, arr.size);
            break;
        default:
            break;
    }
    if (arr.intList == nullptr && arr.floatList == nullptr && arr.doubleList == nullptr) {
        arr.size = 0;
    }
    return arr;
}

// ======================= Test environment setup / cleanup =======================

void SetUpTestCase(void)
{
    if (g_singleKvStore != nullptr) {
        return;
    }
    Options options = {
        .createIfMissing = true,
        .encrypt = false,
        .backup = false,
        .autoSync = true,
        .kvStoreType = KvStoreType::SINGLE_VERSION,
        .securityLevel = S1,
    };
    options.area = Area::EL1;
    AppId appId = { APP_ID };
    options.baseDir = std::string(BASE_DIR_PREFIX) + appId.appId;
    StoreId storeId = { STORE_ID };
    mkdir(options.baseDir.c_str(), (S_IRWXU | S_IRWXG | S_IROTH | S_IXOTH));

    /* [create and] open and initialize kvstore instance. */
    Status status = g_manager.GetSingleKvStore(options, appId, storeId, g_singleKvStore);
    (void)status;

    auto param = std::make_shared<ContextParam>();
    param->area = static_cast<int32_t>(options.area);
    param->baseDir = options.baseDir;
    param->hapName = "cjkvfuzzhap";
    g_contextParam = param;
}

void TearDown(void)
{
    // Clean up files and memory; adjust paths according to actual requirements
    std::string baseDir = std::string(BASE_DIR_PREFIX) + APP_ID;
    (void)remove((baseDir + "/key").c_str());
    (void)remove((baseDir + "/kvdb").c_str());
    (void)remove(baseDir.c_str());
}

// ======================= CQuery fuzz =======================

static void BuildRandomComparisons(OHOS::sptr<CQuery> query, FuzzedDataProvider &provider)
{
    // Equal / NotEqual / GreaterThan / LessThan / GreaterThanOrEqual / LessThanOrEqual
    ValueType v1 = CreateRandomValue(provider);
    query->EqualTo("field_eq", v1);
    FreeValueType(v1);

    ValueType v2 = CreateRandomValue(provider);
    query->NotEqualTo("field_neq", v2);
    FreeValueType(v2);

    ValueType v3 = CreateRandomValue(provider);
    query->GreaterThan("field_gt", v3);
    FreeValueType(v3);

    ValueType v4 = CreateRandomValue(provider);
    query->LessThan("field_lt", v4);
    FreeValueType(v4);

    ValueType v5 = CreateRandomValue(provider);
    query->GreaterThanOrEqualTo("field_ge", v5);
    FreeValueType(v5);

    ValueType v6 = CreateRandomValue(provider);
    query->LessThanOrEqualTo("field_le", v6);
    FreeValueType(v6);
}

static void BuildRandomQuery(FuzzedDataProvider &provider, OHOS::sptr<CQuery> query)
{
    if (query == nullptr) {
        return;
    }
    query->Reset();

    BuildRandomComparisons(query, provider);

    // In / NotIn
    CArrNumber nums = MakeRandomCArrNumber(provider);
    query->InNumber("numField", nums);
    query->NotInNumber("numField2", nums);
    FreeCArrNumber(nums);

    CArrStr strs = MakeRandomCArrStr(provider, MAX_STR_LIST_SIZE, MIN_STR_LIST_SIZE);
    query->InString("strField", strs);
    query->NotInString("strField2", strs);
    FreeCArrStr(strs);

    // Like / Unlike
    std::string likeStr = provider.ConsumeRandomLengthString(MAX_LIKE_STR_LEN);
    query->Like("name", likeStr);
    query->Unlike("name", likeStr);

    // Null / NotNull with group
    query->BeginGroup();
    query->IsNull("nullable");
    query->And();
    query->IsNotNull("nullable");
    query->EndGroup();

    // Order / Limit / Prefix / Index / DeviceId
    query->OrderByAsc("orderA");
    query->OrderByDesc("orderB");
    int32_t total = provider.ConsumeIntegralInRange<int32_t>(0, MAX_QUERY_LIMIT);
    int32_t offset = provider.ConsumeIntegralInRange<int32_t>(0, total);
    query->Limit(total, offset);

    query->PrefixKey("prefix_");
    query->SetSuggestIndex("index_1");
    query->DeviceId("device_1");

    (void)query->GetSqlLike();
}

// ======================= Callback functions =======================

static void OnDataChangeCallback(const CChangeNotification valueRef)
{
    (void)valueRef;
}

static void OnSyncCompleteCallback(const CStringNum valueRef)
{
    (void)valueRef;
}

static void OnServiceDieCallback()
{
    // no-op
}

// ======================= CJSingleKVStore fuzz =======================

static void FuzzStoreEntries(CJSingleKVStore &store, FuzzedDataProvider &provider)
{
    // Build a batch of random entries, covering Put / PutBatch / Delete / DeleteBatch / Get
    uint8_t count = provider.ConsumeIntegralInRange<uint8_t>(MIN_BATCH_COUNT, MAX_BATCH_COUNT);
    CArrEntry batch {};
    batch.size = count;
    batch.head = static_cast<CEntry *>(malloc(sizeof(CEntry) * count));
    if (batch.head == nullptr) {
        batch.size = 0;
        return;
    }

    std::vector<std::string> keys;
    keys.reserve(count);

    for (int64_t i = 0; i < batch.size; ++i) {
        std::string keyStr = "k_" + provider.ConsumeRandomLengthString(MAX_KEY_STR_LEN);
        if (keyStr.empty()) {
            keyStr = "k_default";
        }
        keys.push_back(keyStr);
        batch.head[i].key = AllocCString(keyStr);
        batch.head[i].value = CreateRandomValue(provider);

        // Single Put; free the temporary ValueType right after use,
        // batch entries are freed at the end via FreeCArrEntry
        (void)store.Put(keyStr, batch.head[i].value);
        FreeValueType(batch.head[i].value);
        // Generate another value so the batch entry can be reused
        batch.head[i].value = CreateRandomValue(provider);
    }

    // PutBatch
    (void)store.PutBatch(batch);

    // Delete / DeleteBatch / RemoveDeviceData
    if (!keys.empty()) {
        (void)store.Delete(keys.front());
    }

    CArrStr cArrStr {};
    cArrStr.size = static_cast<int64_t>(keys.size());
    cArrStr.head = static_cast<char **>(malloc(sizeof(char *) * cArrStr.size));
    if (cArrStr.head != nullptr) {
        for (int64_t i = 0; i < cArrStr.size; ++i) {
            cArrStr.head[i] = AllocCString(keys[static_cast<size_t>(i)]);
        }
        (void)store.DeleteBatch(cArrStr);
    }

    (void)store.RemoveDeviceData(provider.ConsumeRandomLengthString(MAX_DEVICE_ID_LEN));

    // Get
    if (!keys.empty()) {
        int32_t errGet = 0;
        ValueType got = store.Get(keys.front(), errGet);
        FreeValueType(got);
    }

    // Free structures used by batch / DeleteBatch
    FreeCArrEntry(batch);
    FreeCArrStr(cArrStr);
}

static void FuzzStoreQuery(CJSingleKVStore &store, FuzzedDataProvider &provider)
{
    // CQuery + GetEntries / GetResultSet / GetResultSize
    OHOS::sptr<CQuery> query = new (std::nothrow) CQuery();
    if (query == nullptr) {
        return;
    }
    BuildRandomQuery(provider, query);
    int32_t errCode = 0;
    CArrEntry entriesByQuery = store.GetEntries(query, errCode);
    FreeCArrEntry(entriesByQuery);

    CArrEntry entriesByPrefix = store.GetEntries("k_", errCode);
    FreeCArrEntry(entriesByPrefix);

    int32_t errRs = 0;
    (void)store.GetResultSetByString("k_", errRs);
    (void)store.GetResultSetByQuery(query, errRs);

    int32_t errCount = 0;
    (void)store.GetResultSize(query, errCount);
}

static void FuzzStoreTransaction(CJSingleKVStore &store, FuzzedDataProvider &provider)
{
    // Transaction: StartTransaction / Commit / Rollback
    (void)store.StartTransaction();
    (void)store.Commit();
    (void)store.Rollback();

    // Backup / Restore / DeleteBackup
    std::string fileName = "bak_" + provider.ConsumeRandomLengthString(MAX_BACKUP_FILE_LEN);
    (void)store.Backup(fileName);
    (void)store.Restore(fileName);

    CArrStr backupNames {};
    backupNames.size = BACKUP_FILE_COUNT;
    backupNames.head = static_cast<char **>(malloc(sizeof(char *) * backupNames.size));
    if (backupNames.head == nullptr) {
        return;
    }
    backupNames.head[0] = AllocCString(fileName);
    int32_t errDel = 0;
    CStringNum delRes = store.DeleteBackup(backupNames, errDel);
    FreeCStringNum(delRes);
    FreeCArrStr(backupNames);
}

static void FuzzStoreSync(CJSingleKVStore &store, FuzzedDataProvider &provider)
{
    OHOS::sptr<CQuery> query = new (std::nothrow) CQuery();
    if (query == nullptr) {
        return;
    }
    BuildRandomQuery(provider, query);

    // EnableSync / SetSyncRange / SetSyncParam / Sync / SyncByQuery
    (void)store.EnableSync(provider.ConsumeBool());

    CArrStr localLabels = MakeRandomCArrStr(provider, MAX_LABEL_LIST_SIZE, MIN_LABEL_LIST_SIZE);
    CArrStr remoteLabels = MakeRandomCArrStr(provider, MAX_LABEL_LIST_SIZE, MIN_LABEL_LIST_SIZE);
    (void)store.SetSyncRange(localLabels, remoteLabels);
    FreeCArrStr(localLabels);
    FreeCArrStr(remoteLabels);

    uint32_t delayMs = provider.ConsumeIntegral<uint32_t>();
    (void)store.SetSyncParam(delayMs);

    CArrStr deviceIds = MakeRandomCArrStr(provider, MAX_LABEL_LIST_SIZE, MIN_LABEL_LIST_SIZE);
    uint8_t mode = provider.ConsumeIntegral<uint8_t>();
    (void)store.Sync(deviceIds, mode, delayMs);
    (void)store.SyncByQuery(deviceIds, query, mode, delayMs);
    FreeCArrStr(deviceIds);
}

static void FuzzStoreCallbacks(CJSingleKVStore &store, FuzzedDataProvider &provider)
{
    // Data change callbacks: OnDataChange / OffDataChange / OffAllDataChange
    uint8_t subType = provider.ConsumeIntegralInRange<uint8_t>(0, SUBSCRIBE_COUNT - 1);
    (void)store.OnDataChange(subType, OnDataChangeCallback);
    (void)store.OffDataChange(OnDataChangeCallback);
    (void)store.OffAllDataChange();

    // Sync complete callbacks: OnSyncComplete / OffAllSyncComplete
    (void)store.OnSyncComplete(OnSyncCompleteCallback);
    (void)store.OffAllSyncComplete();

    int32_t errSec = 0;
    (void)store.GetSecurityLevel(errSec);
}

static void CJSingleKVStoreFuzz(FuzzedDataProvider &provider)
{
    if (g_singleKvStore == nullptr || g_contextParam == nullptr) {
        return;
    }

    CJSingleKVStore store(STORE_ID);
    store.SetKvStorePtr(g_singleKvStore);
    store.SetContextParam(g_contextParam);

    FuzzStoreEntries(store, provider);
    FuzzStoreQuery(store, provider);
    FuzzStoreTransaction(store, provider);
    FuzzStoreSync(store, provider);
    FuzzStoreCallbacks(store, provider);
}

// ======================= CJDeviceKVStore fuzz =======================

static void CJDeviceKVStoreFuzz(FuzzedDataProvider &provider)
{
    if (g_singleKvStore == nullptr || g_contextParam == nullptr) {
        return;
    }

    CJDeviceKVStore store(STORE_ID);
    store.SetKvStorePtr(g_singleKvStore);
    store.SetContextParam(g_contextParam);

    std::string deviceId = "dev_" + provider.ConsumeRandomLengthString(MAX_DEVICE_ID_LEN);
    std::string keyPrefix = "k_" + provider.ConsumeRandomLengthString(MAX_KEY_PREFIX_LEN);

    int32_t errGetDev = 0;
    ValueType v = store.Get(deviceId, keyPrefix, errGetDev);
    FreeValueType(v);

    OHOS::sptr<CQuery> query = new (std::nothrow) CQuery();
    if (query != nullptr) {
        BuildRandomQuery(provider, query);
        int32_t err1 = 0;
        CArrEntry e1 = store.GetEntries(deviceId, keyPrefix, err1);
        FreeCArrEntry(e1);

        int32_t err2 = 0;
        CArrEntry e2 = store.GetEntries(deviceId, query, err2);
        FreeCArrEntry(e2);

        int32_t errRs1 = 0;
        (void)store.GetResultSet(deviceId, keyPrefix, errRs1);

        int32_t errRs2 = 0;
        (void)store.GetResultSetQuery(deviceId, query, errRs2);

        int32_t errSize = 0;
        (void)store.GetResultSize(deviceId, query, errSize);
    }
}

// ======================= CKvStoreResultSet fuzz =======================

static void CKvStoreResultSetFuzz(FuzzedDataProvider &provider)
{
    (void)provider;
    if (g_singleKvStore == nullptr) {
        return;
    }

    // Build a result set with a simple key-prefix query, then exercise all
    // methods of CKvStoreResultSet
    DistributedKVStore::DataQuery dataQuery;
    dataQuery.KeyPrefix("k_");
    std::shared_ptr<DistributedKv::KvStoreResultSet> kvResultSet;
    Status status = g_singleKvStore->GetResultSet(dataQuery, kvResultSet);
    if (status != Status::SUCCESS || kvResultSet == nullptr) {
        return;
    }

    CKvStoreResultSet wrapper(kvResultSet);
    int32_t count = wrapper.GetCount();
    (void)count;

    (void)wrapper.GetPosition();
    (void)wrapper.IsBeforeFirst();
    (void)wrapper.IsAfterLast();

    if (wrapper.MoveToFirst()) {
        (void)wrapper.IsFirst();
        CEntry entry = wrapper.GetEntry();
        if (entry.key != nullptr) {
            free(entry.key);
            entry.key = nullptr;
        }
        FreeValueType(entry.value);
    }
    if (wrapper.MoveToLast()) {
        (void)wrapper.IsLast();
    }

    (void)wrapper.MoveToNext();
    (void)wrapper.MoveToPrevious();
    (void)wrapper.Move(MOVE_STEP);
    (void)wrapper.MoveToPosition(FIRST_POSITION);
}

// ======================= CJKVManager observer fuzz =======================

static void CJKVManagerObserverFuzz(FuzzedDataProvider &provider)
{
    (void)provider;
    CJKVManager manager;
    (void)manager.OnDistributedDataServiceDie(OnServiceDieCallback);
    (void)manager.OffDistributedDataServiceDie(OnServiceDieCallback);
    (void)manager.OffAllDistributedDataServiceDie();
}

} // namespace DistributedKVStore
} // namespace OHOS

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    FuzzedDataProvider provider(data, size);
    OHOS::DistributedKVStore::SetUpTestCase();
    OHOS::DistributedKVStore::CJSingleKVStoreFuzz(provider);
    OHOS::DistributedKVStore::CJDeviceKVStoreFuzz(provider);
    OHOS::DistributedKVStore::CKvStoreResultSetFuzz(provider);
    OHOS::DistributedKVStore::CJKVManagerObserverFuzz(provider);
    OHOS::DistributedKVStore::TearDown();
    return 0;
}
