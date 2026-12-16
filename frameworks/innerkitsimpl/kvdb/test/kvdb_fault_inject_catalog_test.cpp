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
#include <gtest/gtest.h>

#include <cerrno>
#include <fstream>
#include <sys/stat.h>
#include <vector>

#include "single_store_impl.h"
#include "store_manager.h"
#include "types.h"

using namespace testing::ext;

#define BASE_DIR "/data/service/el1/public/database/KvFaultInjectCatalogTest"

namespace OHOS::DistributedKv {
namespace {
constexpr const char *CONFIG_PATH = BASE_DIR "/kvdb_fault_inject_config.json";
constexpr const char *TEST_APP = "KvFaultInjectCatalogTest";
constexpr const char *CATALOG_STORE = "catalog_store";
constexpr int CATALOG_SEED_ENTRIES = 2;

void RemoveCatalogConfig()
{
    if (remove(CONFIG_PATH) != 0 && errno != ENOENT) {
        GTEST_LOG_(WARNING) << "remove catalog config failed, errno: " << errno;
    }
}

void WriteCatalogConfig(const std::string &content)
{
    std::ofstream fout(CONFIG_PATH, std::ios::trunc);
    fout << content;
    fout.close();
}

Key CatKey(const std::string &name)
{
    return Key(name);
}

Value CatValue(const std::string &name)
{
    return Value(name);
}

Options CatalogOptions()
{
    Options options;
    options.kvStoreType = SINGLE_VERSION;
    options.securityLevel = S1;
    options.area = EL1;
    options.baseDir = BASE_DIR;
    return options;
}

std::shared_ptr<SingleKvStore> OpenCatalogStore()
{
    AppId appId = { TEST_APP };
    StoreId storeId = { CATALOG_STORE };
    (void)StoreManager::GetInstance().Delete(appId, storeId, BASE_DIR);
    Status status = SUCCESS;
    return StoreManager::GetInstance().GetKVStore(appId, storeId, CatalogOptions(), status);
}

std::shared_ptr<SingleKvStore> ReopenCatalogStore()
{
    AppId appId = { TEST_APP };
    StoreId storeId = { CATALOG_STORE };
    Status status = SUCCESS;
    return StoreManager::GetInstance().GetKVStore(appId, storeId, CatalogOptions(), status);
}
}

class KvFaultInjectCatalogTest : public testing::Test {
public:
    static void SetUpTestCase(void)
    {
        mkdir(BASE_DIR, (S_IRWXU | S_IRWXG | S_IROTH | S_IXOTH));
    }

    static void TearDownTestCase(void)
    {
        AppId appId = { TEST_APP };
        StoreId storeId = { CATALOG_STORE };
        (void)StoreManager::GetInstance().CloseKVStore(appId, storeId);
        (void)StoreManager::GetInstance().Delete(appId, storeId, BASE_DIR);
        (void)remove(BASE_DIR "/kvdb");
        (void)remove(BASE_DIR);
    }

    void SetUp() override
    {
        RemoveCatalogConfig();
    }

    void TearDown() override
    {
        AppId appId = { TEST_APP };
        StoreId storeId = { CATALOG_STORE };
        (void)StoreManager::GetInstance().CloseKVStore(appId, storeId);
        (void)StoreManager::GetInstance().Delete(appId, storeId, BASE_DIR);
        RemoveCatalogConfig();
    }
};

/**
 * @tc.name: KvFaultInject_Catalog_PutOverloads_001
 * @tc.desc: every public put overload surfaces the corruption code.
 * @tc.type: FUNC
 */
HWTEST_F(KvFaultInjectCatalogTest, KvFaultInject_Catalog_PutOverloads_001, TestSize.Level2)
{
    WriteCatalogConfig(
        R"({"stores": {"catalog_store": {"operations": {"put": {"count": 99}}}}})");
    auto store = OpenCatalogStore();
    ASSERT_NE(store, nullptr);

    EXPECT_EQ(store->Put(CatKey("k1"), CatValue("v1")), Status::DATA_CORRUPTED);
    std::vector<Entry> entries = { { CatKey("k2"), CatValue("v2") } };
    EXPECT_EQ(store->PutBatch(entries), Status::DATA_CORRUPTED);
    Value value;
    EXPECT_EQ(store->Get(CatKey("k1"), value), Status::KEY_NOT_FOUND);
    EXPECT_EQ(store->Get(CatKey("k2"), value), Status::KEY_NOT_FOUND);
}

/**
 * @tc.name: KvFaultInject_Catalog_DeleteOverloads_002
 * @tc.desc: every public delete overload surfaces the corruption code.
 * @tc.type: FUNC
 */
HWTEST_F(KvFaultInjectCatalogTest, KvFaultInject_Catalog_DeleteOverloads_002, TestSize.Level2)
{
    auto store = OpenCatalogStore();
    ASSERT_NE(store, nullptr);
    ASSERT_EQ(store->Put(CatKey("k1"), CatValue("v1")), Status::SUCCESS);
    (void)StoreManager::GetInstance().CloseKVStore(AppId{ TEST_APP }, StoreId{ CATALOG_STORE });
    WriteCatalogConfig(
        R"({"stores": {"catalog_store": {"operations": {"delete": {"count": 99}}}}})");
    store = ReopenCatalogStore();
    ASSERT_NE(store, nullptr);

    EXPECT_EQ(store->Delete(CatKey("k1")), Status::DATA_CORRUPTED);
    std::vector<Key> keys = { CatKey("k1") };
    EXPECT_EQ(store->DeleteBatch(keys), Status::DATA_CORRUPTED);
    Value value;
    EXPECT_EQ(store->Get(CatKey("k1"), value), Status::SUCCESS);
}

/**
 * @tc.name: KvFaultInject_Catalog_GetOverloads_003
 * @tc.desc: the sync and async get forms surface the corruption code.
 * @tc.type: FUNC
 */
HWTEST_F(KvFaultInjectCatalogTest, KvFaultInject_Catalog_GetOverloads_003, TestSize.Level2)
{
    WriteCatalogConfig(
        R"({"stores": {"catalog_store": {"operations": {"get": {"count": 99}}}}})");
    auto store = OpenCatalogStore();
    ASSERT_NE(store, nullptr);
    ASSERT_EQ(store->Put(CatKey("k1"), CatValue("v1")), Status::SUCCESS);

    Value value;
    EXPECT_EQ(store->Get(CatKey("k1"), value), Status::DATA_CORRUPTED);
    Status asyncStatus = SUCCESS;
    store->Get(CatKey("k1"), "", [&](Status status, Value &&result) {
        asyncStatus = status;
        (void)result;
    });
    EXPECT_EQ(asyncStatus, Status::DATA_CORRUPTED);
}

/**
 * @tc.name: KvFaultInject_Catalog_GetEntriesOverloads_004
 * @tc.desc: every getEntries/GetCount form surfaces the corruption code.
 * @tc.type: FUNC
 */
HWTEST_F(KvFaultInjectCatalogTest, KvFaultInject_Catalog_GetEntriesOverloads_004, TestSize.Level2)
{
    WriteCatalogConfig(
        R"({"stores": {"catalog_store": {"operations": {"getEntries": {"count": 99}}}}})");
    auto store = OpenCatalogStore();
    ASSERT_NE(store, nullptr);
    ASSERT_EQ(store->Put(CatKey("k_1"), CatValue("v1")), Status::SUCCESS);

    std::vector<Entry> entries;
    EXPECT_EQ(store->GetEntries(CatKey("k_"), entries), Status::DATA_CORRUPTED);
    DataQuery query;
    query.KeyPrefix("k_");
    EXPECT_EQ(store->GetEntries(query, entries), Status::DATA_CORRUPTED);
    EXPECT_EQ(store->GetDeviceEntries("", entries), Status::DATA_CORRUPTED);
    int count = 0;
    EXPECT_EQ(store->GetCount(query, count), Status::DATA_CORRUPTED);
}

/**
 * @tc.name: KvFaultInject_Catalog_GetResultSetOverloads_005
 * @tc.desc: both GetResultSet forms surface the corruption code.
 * @tc.type: FUNC
 */
HWTEST_F(KvFaultInjectCatalogTest, KvFaultInject_Catalog_GetResultSetOverloads_005, TestSize.Level2)
{
    WriteCatalogConfig(
        R"({"stores": {"catalog_store": {"operations": {"getResultSet": {"count": 99}}}}})");
    auto store = OpenCatalogStore();
    ASSERT_NE(store, nullptr);
    ASSERT_EQ(store->Put(CatKey("k_1"), CatValue("v1")), Status::SUCCESS);

    std::shared_ptr<KvStoreResultSet> resultSet = nullptr;
    EXPECT_EQ(store->GetResultSet(CatKey("k_"), resultSet), Status::DATA_CORRUPTED);
    EXPECT_EQ(resultSet, nullptr);
    DataQuery query;
    query.KeyPrefix("k_");
    EXPECT_EQ(store->GetResultSet(query, resultSet), Status::DATA_CORRUPTED);
    EXPECT_EQ(resultSet, nullptr);
}

/**
 * @tc.name: KvFaultInject_Catalog_TransactionOverloads_006
 * @tc.desc: the transaction family surfaces the corruption code.
 * @tc.type: FUNC
 */
HWTEST_F(KvFaultInjectCatalogTest, KvFaultInject_Catalog_TransactionOverloads_006, TestSize.Level2)
{
    WriteCatalogConfig(
        R"({"stores": {"catalog_store": {"operations": {"transaction": {"count": 99}}}}})");
    auto store = OpenCatalogStore();
    ASSERT_NE(store, nullptr);

    EXPECT_EQ(store->StartTransaction(), Status::DATA_CORRUPTED);
    EXPECT_EQ(store->Commit(), Status::DATA_CORRUPTED);
    EXPECT_EQ(store->Rollback(), Status::DATA_CORRUPTED);
}

/**
 * @tc.name: KvFaultInject_Catalog_ResultSetReadOverloads_007
 * @tc.desc: every result-set read method reports the failure semantics.
 * @tc.type: FUNC
 */
HWTEST_F(KvFaultInjectCatalogTest, KvFaultInject_Catalog_ResultSetReadOverloads_007, TestSize.Level2)
{
    auto store = OpenCatalogStore();
    ASSERT_NE(store, nullptr);
    for (int i = 0; i < CATALOG_SEED_ENTRIES; i++) {
        ASSERT_EQ(store->Put(CatKey("k_" + std::to_string(i)), CatValue("v")), Status::SUCCESS);
    }
    (void)StoreManager::GetInstance().CloseKVStore(AppId{ TEST_APP }, StoreId{ CATALOG_STORE });
    WriteCatalogConfig(
        R"({"stores": {"catalog_store": {"operations": {"resultSetRead": {"count": 99}}}}})");
    store = ReopenCatalogStore();
    ASSERT_NE(store, nullptr);

    std::shared_ptr<KvStoreResultSet> resultSet = nullptr;
    ASSERT_EQ(store->GetResultSet(CatKey("k_"), resultSet), Status::SUCCESS);
    ASSERT_NE(resultSet, nullptr);
    EXPECT_FALSE(resultSet->MoveToFirst());
    EXPECT_FALSE(resultSet->MoveToLast());
    EXPECT_FALSE(resultSet->MoveToNext());
    EXPECT_FALSE(resultSet->MoveToPrevious());
    EXPECT_FALSE(resultSet->Move(1));
    EXPECT_FALSE(resultSet->MoveToPosition(0));
    EXPECT_FALSE(resultSet->IsFirst());
    EXPECT_FALSE(resultSet->IsLast());
    EXPECT_FALSE(resultSet->IsBeforeFirst());
    EXPECT_FALSE(resultSet->IsAfterLast());
    EXPECT_EQ(resultSet->GetCount(), KvStoreResultSet::INVALID_COUNT);
    EXPECT_EQ(resultSet->GetPosition(), KvStoreResultSet::INVALID_POSITION);
    EXPECT_FALSE(resultSet->IsSchemaStore());
    Entry entry;
    EXPECT_EQ(resultSet->GetEntry(entry), Status::DATA_CORRUPTED);
    EXPECT_EQ(resultSet->Close(), Status::SUCCESS);
}

/**
 * @tc.name: KvFaultInject_Catalog_MethodLevelOverloads_008
 * @tc.desc: file-level methods are injectable by name.
 * @tc.type: FUNC
 */
HWTEST_F(KvFaultInjectCatalogTest, KvFaultInject_Catalog_MethodLevelOverloads_008, TestSize.Level2)
{
    WriteCatalogConfig(R"({"stores": {"catalog_store": {"methods": {
        "Backup": {"count": 1}, "Restore": {"count": 1},
        "DeleteBackup": {"count": 1}}}}})");
    auto store = OpenCatalogStore();
    ASSERT_NE(store, nullptr);

    EXPECT_EQ(store->Backup("mock_backup", BASE_DIR), Status::DATA_CORRUPTED);
    EXPECT_EQ(store->Restore("mock_backup", BASE_DIR), Status::DATA_CORRUPTED);
    std::map<std::string, Status> statusMap;
    std::vector<std::string> files = { "mock_backup" };
    EXPECT_EQ(store->DeleteBackup(files, BASE_DIR, statusMap), Status::DATA_CORRUPTED);
}

/**
 * @tc.name: KvFaultInject_Catalog_DelegateFamilies_009
 * @tc.desc: count=0 entries never inject; family methods delegate to the real impl.
 * @tc.type: FUNC
 */
HWTEST_F(KvFaultInjectCatalogTest, KvFaultInject_Catalog_DelegateFamilies_009, TestSize.Level2)
{
    auto store = OpenCatalogStore();
    ASSERT_NE(store, nullptr);
    ASSERT_EQ(store->Put(CatKey("k_1"), CatValue("v")), Status::SUCCESS);
    (void)StoreManager::GetInstance().CloseKVStore(AppId{ TEST_APP }, StoreId{ CATALOG_STORE });
    WriteCatalogConfig(R"({"stores": {"catalog_store": {"operations": {
        "put": { "count": 0 }, "get": { "count": 0 }, "getEntries": { "count": 0 },
        "getResultSet": { "count": 0 }, "transaction": { "count": 0 },
        "resultSetRead": { "count": 0 }}}}})");
    store = ReopenCatalogStore();
    ASSERT_NE(store, nullptr);

    EXPECT_EQ(store->Put(CatKey("k_2"), CatValue("v")), Status::SUCCESS);
    Value value;
    EXPECT_EQ(store->Get(CatKey("k_1"), value), Status::SUCCESS);
    EXPECT_EQ(value.ToString(), "v");
    std::vector<Entry> entries;
    EXPECT_EQ(store->GetEntries(CatKey("k_"), entries), Status::SUCCESS);
    DataQuery query;
    query.KeyPrefix("k_");
    EXPECT_EQ(store->GetEntries(query, entries), Status::SUCCESS);
    int count = 0;
    EXPECT_EQ(store->GetCount(query, count), Status::SUCCESS);
    std::shared_ptr<KvStoreResultSet> resultSet = nullptr;
    EXPECT_EQ(store->GetResultSet(CatKey("k_"), resultSet), Status::SUCCESS);
    ASSERT_NE(resultSet, nullptr);
    EXPECT_TRUE(resultSet->MoveToNext());
    Entry entry;
    EXPECT_EQ(resultSet->GetEntry(entry), Status::SUCCESS);
    EXPECT_EQ(resultSet->Close(), Status::SUCCESS);
    EXPECT_EQ(store->StartTransaction(), Status::SUCCESS);
    EXPECT_EQ(store->Commit(), Status::SUCCESS);
}

/**
 * @tc.name: KvFaultInject_Catalog_DelegateMethods_010
 * @tc.desc: count=0 method entries never inject; file-level calls delegate.
 * @tc.type: FUNC
 */
HWTEST_F(KvFaultInjectCatalogTest, KvFaultInject_Catalog_DelegateMethods_010, TestSize.Level2)
{
    auto store = OpenCatalogStore();
    ASSERT_NE(store, nullptr);
    (void)StoreManager::GetInstance().CloseKVStore(AppId{ TEST_APP }, StoreId{ CATALOG_STORE });
    WriteCatalogConfig(R"({"stores": {"catalog_store": {"methods": {
        "Backup": { "count": 0 }, "Restore": { "count": 0 },
        "DeleteBackup": { "count": 0 }}}}})");
    store = ReopenCatalogStore();
    ASSERT_NE(store, nullptr);

    EXPECT_NE(store->Backup("mock_backup", BASE_DIR), Status::DATA_CORRUPTED);
    EXPECT_NE(store->Restore("mock_backup", BASE_DIR), Status::DATA_CORRUPTED);
    std::map<std::string, Status> statusMap;
    std::vector<std::string> files = { "mock_backup" };
    EXPECT_NE(store->DeleteBackup(files, BASE_DIR, statusMap), Status::DATA_CORRUPTED);
}
}
