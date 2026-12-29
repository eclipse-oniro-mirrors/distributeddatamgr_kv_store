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

#include <atomic>
#include <cerrno>
#include <cmath>
#include <functional>
#include <fstream>
#include <sys/stat.h>
#include <thread>
#include <vector>

#include "kv_fault_injector.h"
#include "single_store_impl.h"
#include "store_manager.h"
#include "store_result_set_decorator.h"
#include "store_util.h"
#include "types.h"

using namespace testing::ext;

#define BASE_DIR "/data/service/el1/public/database/KvFaultInjectTest"

namespace OHOS::DistributedKv {
namespace {
constexpr const char *CONFIG_PATH = BASE_DIR "/kvdb_fault_inject_config.json";
constexpr const char *TEST_APP = "KvFaultInjectTest";
constexpr const char *STORE_ID = "KvFaultMockStore";
constexpr int CONCURRENT_ROUNDS = 500;
constexpr int CONCURRENT_BUDGET = 8;
constexpr int CONCURRENT_THREADS = 4;
constexpr int INSTANCE_THREADS = 8;
constexpr int INSTANCE_ROUNDS = 100;
constexpr int INSTANCE_BUDGET = 16;
constexpr int DEFAULT_PROBE_ROUNDS = 10;
constexpr int ZERO_PROBABILITY_SAMPLES = 100;
constexpr int SEED_ENTRIES = 3;
constexpr int RATE_LIMIT_CROSSING_HITS = 300;

void RemoveConfig()
{
    if (remove(CONFIG_PATH) != 0 && errno != ENOENT) {
        GTEST_LOG_(WARNING) << "remove config failed, errno: " << errno;
    }
}

void WriteConfig(const std::string &content)
{
    std::ofstream fout(CONFIG_PATH, std::ios::trunc);
    fout << content;
    fout.close();
}

Key TestKey(const std::string &name)
{
    return Key(name);
}

Value TestValue(const std::string &name)
{
    return Value(name);
}

Options DefaultOptions(KvStoreType type = SINGLE_VERSION)
{
    Options options;
    options.kvStoreType = type;
    options.securityLevel = S1;
    options.area = EL1;
    options.baseDir = BASE_DIR;
    return options;
}

void HitBudgetWorker(const std::shared_ptr<KvFaultInjector> &injector, std::atomic<int> &hits)
{
    for (int i = 0; i < CONCURRENT_ROUNDS; i++) {
        if (injector->Check(KvFaultOp::PUT)) {
            hits.fetch_add(1);
        }
    }
}

void OwnBudgetWorker(std::atomic<int> &failedThreads)
{
    KvFaultInjector injector(BASE_DIR, STORE_ID);
    int hits = 0;
    for (int i = 0; i < INSTANCE_ROUNDS; i++) {
        if (injector.Check(KvFaultOp::PUT)) {
            hits++;
        }
    }
    if (hits != INSTANCE_BUDGET) {
        failedThreads.fetch_add(1);
    }
}
}

class KvFaultInjectTest : public testing::Test {
public:
    static void SetUpTestCase(void)
    {
        mkdir(BASE_DIR, (S_IRWXU | S_IRWXG | S_IROTH | S_IXOTH));
    }

    static void TearDownTestCase(void)
    {
        RemoveConfig();
        AppId appId = { TEST_APP };
        StoreId storeId = { STORE_ID };
        (void)StoreManager::GetInstance().CloseKVStore(appId, storeId);
        (void)StoreManager::GetInstance().Delete(appId, storeId, BASE_DIR);
        (void)remove(BASE_DIR "/kvdb");
        (void)remove(BASE_DIR);
    }

    void SetUp() override
    {
        RemoveConfig();
    }

    void TearDown() override
    {
        AppId appId = { TEST_APP };
        StoreId storeId = { STORE_ID };
        (void)StoreManager::GetInstance().CloseKVStore(appId, storeId);
        (void)StoreManager::GetInstance().Delete(appId, storeId, BASE_DIR);
        RemoveConfig();
    }

protected:
    std::shared_ptr<SingleKvStore> OpenStore(const std::string &storeId = STORE_ID,
        KvStoreType type = SINGLE_VERSION, Status *openStatus = nullptr)
    {
        AppId appId = { TEST_APP };
        StoreId sid = { storeId };
        (void)StoreManager::GetInstance().Delete(appId, sid, BASE_DIR);
        Status status = SUCCESS;
        auto store = StoreManager::GetInstance().GetKVStore(appId, sid, DefaultOptions(type), status);
        if (openStatus != nullptr) {
            *openStatus = status;
        }
        return store;
    }

    std::shared_ptr<SingleKvStore> ReopenStore(const std::string &storeId = STORE_ID,
        KvStoreType type = SINGLE_VERSION)
    {
        AppId appId = { TEST_APP };
        StoreId sid = { storeId };
        Status status = SUCCESS;
        return StoreManager::GetInstance().GetKVStore(appId, sid, DefaultOptions(type), status);
    }

    void CloseStore(const std::string &storeId = STORE_ID)
    {
        AppId appId = { TEST_APP };
        StoreId sid = { storeId };
        (void)StoreManager::GetInstance().CloseKVStore(appId, sid);
    }
};

/**
 * @tc.name: KvFaultInject_NoConfig_001
 * @tc.desc: a missing config file leaves the injector unconfigured.
 * @tc.type: FUNC
 */
HWTEST_F(KvFaultInjectTest, KvFaultInject_NoConfig_001, TestSize.Level1)
{
    KvFaultInjector injector(BASE_DIR, STORE_ID);
    EXPECT_FALSE(injector.HasEntry());
    EXPECT_FALSE(injector.Check(KvFaultOp::PUT));
    EXPECT_FALSE(injector.ConsumeOpen());
}

/**
 * @tc.name: KvFaultInject_DefaultParams_002
 * @tc.desc: absent count/probability keep the defaults (unlimited, always).
 * @tc.type: FUNC
 */
HWTEST_F(KvFaultInjectTest, KvFaultInject_DefaultParams_002, TestSize.Level1)
{
    WriteConfig(R"({"stores": {"KvFaultMockStore": {"operations": {"put": {}}}}})");
    KvFaultInjector injector(BASE_DIR, STORE_ID);
    EXPECT_TRUE(injector.HasEntry());
    for (int i = 0; i < DEFAULT_PROBE_ROUNDS; i++) {
        EXPECT_TRUE(injector.Check(KvFaultOp::PUT));
    }
}

/**
 * @tc.name: KvFaultInject_CountExhaust_003
 * @tc.desc: count N injects N times then the verdict naturally recovers.
 * @tc.type: FUNC
 */
HWTEST_F(KvFaultInjectTest, KvFaultInject_CountExhaust_003, TestSize.Level1)
{
    WriteConfig(R"({"stores": {"KvFaultMockStore": {"operations": {"put": {"count": 2}}}}})");
    KvFaultInjector injector(BASE_DIR, STORE_ID);
    EXPECT_TRUE(injector.Check(KvFaultOp::PUT));
    EXPECT_TRUE(injector.Check(KvFaultOp::PUT));
    EXPECT_FALSE(injector.Check(KvFaultOp::PUT));
}

/**
 * @tc.name: KvFaultInject_ProbabilityInvalid_004
 * @tc.desc: out-of-range probability rejects the whole entry.
 * @tc.type: FUNC
 */
HWTEST_F(KvFaultInjectTest, KvFaultInject_ProbabilityInvalid_004, TestSize.Level1)
{
    WriteConfig(R"({"stores": {"KvFaultMockStore": {"operations": {"put": {"probability": 150}}}}})");
    KvFaultInjector injector(BASE_DIR, STORE_ID);
    EXPECT_FALSE(injector.HasEntry());
    EXPECT_FALSE(injector.Check(KvFaultOp::PUT));
}

/**
 * @tc.name: KvFaultInject_ProbabilityNoConsume_005
 * @tc.desc: a missed probability sample never consumes budget (multi-thread).
 * @tc.type: FUNC
 */
HWTEST_F(KvFaultInjectTest, KvFaultInject_ProbabilityNoConsume_005, TestSize.Level2)
{
    WriteConfig(R"({"stores": {"KvFaultMockStore": {"operations": {"put": {"count": 8, "probability": 50}}}}})");
    auto injector = std::make_shared<KvFaultInjector>(BASE_DIR, STORE_ID);
    std::atomic<int> hits = { 0 };
    std::vector<std::thread> workers;
    for (int t = 0; t < CONCURRENT_THREADS; t++) {
        workers.emplace_back(HitBudgetWorker, injector, std::ref(hits));
    }
    for (auto &worker : workers) {
        worker.join();
    }
    EXPECT_EQ(hits.load(), CONCURRENT_BUDGET);
}

/**
 * @tc.name: KvFaultInject_BadConfigFailSafe_006
 * @tc.desc: invalid JSON content reads as not configured.
 * @tc.type: FUNC
 */
HWTEST_F(KvFaultInjectTest, KvFaultInject_BadConfigFailSafe_006, TestSize.Level1)
{
    WriteConfig("not a json / file");
    KvFaultInjector injector(BASE_DIR, STORE_ID);
    EXPECT_FALSE(injector.HasEntry());
    EXPECT_FALSE(injector.Check(KvFaultOp::PUT));
}

/**
 * @tc.name: KvFaultInject_UnknownFieldTolerated_007
 * @tc.desc: unknown top-level fields are ignored and counted.
 * @tc.type: FUNC
 */
HWTEST_F(KvFaultInjectTest, KvFaultInject_UnknownFieldTolerated_007, TestSize.Level1)
{
    WriteConfig(R"({"stores": {"KvFaultMockStore": {"operations": {"put": {"count": 1}}}}, "futureField": 1})");
    KvFaultInjector injector(BASE_DIR, STORE_ID);
    EXPECT_TRUE(injector.Check(KvFaultOp::PUT));
    EXPECT_FALSE(injector.Check(KvFaultOp::PUT));
}

/**
 * @tc.name: KvFaultInject_MethodLevelEntry_008
 * @tc.desc: per-method entries hit by name only.
 * @tc.type: FUNC
 */
HWTEST_F(KvFaultInjectTest, KvFaultInject_MethodLevelEntry_008, TestSize.Level1)
{
    WriteConfig(R"({"stores": {"KvFaultMockStore": {"methods": {"Backup": {"count": 1}}}}})");
    KvFaultInjector injector(BASE_DIR, STORE_ID);
    EXPECT_TRUE(injector.CheckMethod("Backup"));
    EXPECT_FALSE(injector.CheckMethod("Backup"));
    EXPECT_FALSE(injector.CheckMethod("Put"));
    EXPECT_FALSE(injector.Check(KvFaultOp::PUT));
}

/**
 * @tc.name: KvFaultInject_StoreIdTargeting_009
 * @tc.desc: a config listing another store leaves this one unaffected.
 * @tc.type: FUNC
 */
HWTEST_F(KvFaultInjectTest, KvFaultInject_StoreIdTargeting_009, TestSize.Level1)
{
    WriteConfig(R"({"stores": {"other_store": {"operations": {"put": {}}}}})");
    KvFaultInjector injector(BASE_DIR, STORE_ID);
    EXPECT_FALSE(injector.HasEntry());
}

/**
 * @tc.name: KvFaultInject_OpenEntryParse_010
 * @tc.desc: the open entry consumes independently of data-plane entries.
 * @tc.type: FUNC
 */
HWTEST_F(KvFaultInjectTest, KvFaultInject_OpenEntryParse_010, TestSize.Level1)
{
    WriteConfig(R"({"stores": {"KvFaultMockStore": {"open": {"count": 1}}}})");
    KvFaultInjector injector(BASE_DIR, STORE_ID);
    EXPECT_TRUE(injector.HasEntry());
    EXPECT_TRUE(injector.ConsumeOpen());
    EXPECT_FALSE(injector.ConsumeOpen());
    EXPECT_FALSE(injector.Check(KvFaultOp::PUT));
}

/**
 * @tc.name: KvFaultInject_MultiInstanceBudget_011
 * @tc.desc: separate injector instances (processes) keep independent budgets.
 * @tc.type: FUNC
 */
HWTEST_F(KvFaultInjectTest, KvFaultInject_MultiInstanceBudget_011, TestSize.Level2)
{
    WriteConfig(R"({"stores": {"KvFaultMockStore": {"operations": {"put": {"count": 16}}}}})");
    std::atomic<int> failedThreads = { 0 };
    std::vector<std::thread> workers;
    for (int t = 0; t < INSTANCE_THREADS; t++) {
        workers.emplace_back(OwnBudgetWorker, std::ref(failedThreads));
    }
    for (auto &worker : workers) {
        worker.join();
    }
    EXPECT_EQ(failedThreads.load(), 0);
}

/**
 * @tc.name: KvFaultInject_ReopenRefresh_012
 * @tc.desc: a newly constructed injector (reopened store) re-reads the config.
 * @tc.type: FUNC
 */
HWTEST_F(KvFaultInjectTest, KvFaultInject_ReopenRefresh_012, TestSize.Level1)
{
    WriteConfig(R"({"stores": {"KvFaultMockStore": {"operations": {"put": {"count": 1}}}}})");
    KvFaultInjector first(BASE_DIR, STORE_ID);
    EXPECT_TRUE(first.Check(KvFaultOp::PUT));
    EXPECT_FALSE(first.Check(KvFaultOp::PUT));

    WriteConfig(R"({"stores": {"KvFaultMockStore": {"operations": {"put": {"count": 3}}}}})");
    KvFaultInjector second(BASE_DIR, STORE_ID);
    EXPECT_TRUE(second.Check(KvFaultOp::PUT));
    EXPECT_TRUE(second.Check(KvFaultOp::PUT));
    EXPECT_TRUE(second.Check(KvFaultOp::PUT));
    EXPECT_FALSE(second.Check(KvFaultOp::PUT));
}

/**
 * @tc.name: KvFaultInject_ProbabilityZero_013
 * @tc.desc: probability 0 never injects.
 * @tc.type: FUNC
 */
HWTEST_F(KvFaultInjectTest, KvFaultInject_ProbabilityZero_013, TestSize.Level1)
{
    WriteConfig(R"({"stores": {"KvFaultMockStore": {"operations": {"put": {"probability": 0}}}}})");
    KvFaultInjector injector(BASE_DIR, STORE_ID);
    for (int i = 0; i < ZERO_PROBABILITY_SAMPLES; i++) {
        EXPECT_FALSE(injector.Check(KvFaultOp::PUT));
    }
}

/**
 * @tc.name: KvFaultInject_NegativeCountRejected_014
 * @tc.desc: a count below -1 rejects the entry.
 * @tc.type: FUNC
 */
HWTEST_F(KvFaultInjectTest, KvFaultInject_NegativeCountRejected_014, TestSize.Level1)
{
    WriteConfig(R"({"stores": {"KvFaultMockStore": {"operations": {"put": {"count": -2}}}}})");
    KvFaultInjector injector(BASE_DIR, STORE_ID);
    EXPECT_FALSE(injector.HasEntry());
}

/**
 * @tc.name: KvFaultInject_OpenErrorMode_015
 * @tc.desc: an open entry fails the open while configured; removal recovers.
 * @tc.type: FUNC
 */
HWTEST_F(KvFaultInjectTest, KvFaultInject_OpenErrorMode_015, TestSize.Level1)
{
    WriteConfig(R"({"stores": {"KvFaultMockStore": {"open": {"count": 1}}}})");
    Status status = SUCCESS;
    auto store = OpenStore(STORE_ID, SINGLE_VERSION, &status);
    EXPECT_EQ(status, Status::DATA_CORRUPTED);
    EXPECT_EQ(store, nullptr);

    status = SUCCESS;
    store = OpenStore(STORE_ID, SINGLE_VERSION, &status);
    EXPECT_EQ(status, Status::DATA_CORRUPTED);
    EXPECT_EQ(store, nullptr);

    RemoveConfig();
    status = SUCCESS;
    store = OpenStore(STORE_ID, SINGLE_VERSION, &status);
    EXPECT_EQ(status, SUCCESS);
    EXPECT_NE(store, nullptr);
}

/**
 * @tc.name: KvFaultInject_PutInterface_016
 * @tc.desc: the put family injects without writing.
 * @tc.type: FUNC
 */
HWTEST_F(KvFaultInjectTest, KvFaultInject_PutInterface_016, TestSize.Level1)
{
    auto store = OpenStore();
    ASSERT_NE(store, nullptr);
    CloseStore();
    WriteConfig(R"({"stores": {"KvFaultMockStore": {"operations": {"put": {"count": 2}}}}})");
    store = OpenStore();
    ASSERT_NE(store, nullptr);

    EXPECT_EQ(store->Put(TestKey("k1"), TestValue("v1")), Status::DATA_CORRUPTED);
    Value value;
    EXPECT_EQ(store->Get(TestKey("k1"), value), Status::KEY_NOT_FOUND);
    EXPECT_EQ(store->Put(TestKey("k1"), TestValue("v2")), Status::DATA_CORRUPTED);
    EXPECT_EQ(store->Get(TestKey("k1"), value), Status::KEY_NOT_FOUND);
    EXPECT_EQ(store->Put(TestKey("k1"), TestValue("v3")), Status::SUCCESS);
    EXPECT_EQ(store->Get(TestKey("k1"), value), Status::SUCCESS);
    EXPECT_EQ(value.ToString(), "v3");
}

/**
 * @tc.name: KvFaultInject_DeleteInterface_017
 * @tc.desc: the delete family injects without deleting.
 * @tc.type: FUNC
 */
HWTEST_F(KvFaultInjectTest, KvFaultInject_DeleteInterface_017, TestSize.Level1)
{
    auto store = OpenStore();
    ASSERT_NE(store, nullptr);
    ASSERT_EQ(store->Put(TestKey("k1"), TestValue("v1")), Status::SUCCESS);
    CloseStore();
    WriteConfig(R"({"stores": {"KvFaultMockStore": {"operations": {"delete": {}}}}})");
    store = ReopenStore();
    ASSERT_NE(store, nullptr);

    EXPECT_EQ(store->Delete(TestKey("k1")), Status::DATA_CORRUPTED);
    Value value;
    EXPECT_EQ(store->Get(TestKey("k1"), value), Status::SUCCESS);
    EXPECT_EQ(value.ToString(), "v1");
    std::vector<Key> keys = { TestKey("k1") };
    EXPECT_EQ(store->DeleteBatch(keys), Status::DATA_CORRUPTED);
    EXPECT_EQ(store->Get(TestKey("k1"), value), Status::SUCCESS);
}

/**
 * @tc.name: KvFaultInject_GetInterface_018
 * @tc.desc: the get family injects on the synchronous read.
 * @tc.type: FUNC
 */
HWTEST_F(KvFaultInjectTest, KvFaultInject_GetInterface_018, TestSize.Level1)
{
    auto store = OpenStore();
    ASSERT_NE(store, nullptr);
    ASSERT_EQ(store->Put(TestKey("k1"), TestValue("v1")), Status::SUCCESS);
    CloseStore();
    WriteConfig(R"({"stores": {"KvFaultMockStore": {"operations": {"get": {"count": 1}}}}})");
    store = ReopenStore();
    ASSERT_NE(store, nullptr);

    Value value;
    EXPECT_EQ(store->Get(TestKey("k1"), value), Status::DATA_CORRUPTED);
    EXPECT_EQ(store->Get(TestKey("k1"), value), Status::SUCCESS);
}

/**
 * @tc.name: KvFaultInject_GetEntriesInterface_019
 * @tc.desc: the getEntries family covers both query forms and GetCount.
 * @tc.type: FUNC
 */
HWTEST_F(KvFaultInjectTest, KvFaultInject_GetEntriesInterface_019, TestSize.Level1)
{
    auto store = OpenStore();
    ASSERT_NE(store, nullptr);
    CloseStore();
    WriteConfig(R"({"stores": {"KvFaultMockStore": {"operations": {"getEntries": {}}}}})");
    store = OpenStore();
    ASSERT_NE(store, nullptr);

    std::vector<Entry> entries;
    EXPECT_EQ(store->GetEntries(TestKey("k"), entries), Status::DATA_CORRUPTED);
    DataQuery query;
    query.KeyPrefix("k_");
    EXPECT_EQ(store->GetEntries(query, entries), Status::DATA_CORRUPTED);
    EXPECT_EQ(store->GetDeviceEntries("", entries), Status::DATA_CORRUPTED);
    int count = 0;
    EXPECT_EQ(store->GetCount(query, count), Status::DATA_CORRUPTED);
}

/**
 * @tc.name: KvFaultInject_GetResultSetInterface_020
 * @tc.desc: the getResultSet family fails without producing a result set.
 * @tc.type: FUNC
 */
HWTEST_F(KvFaultInjectTest, KvFaultInject_GetResultSetInterface_020, TestSize.Level1)
{
    auto store = OpenStore();
    ASSERT_NE(store, nullptr);
    CloseStore();
    WriteConfig(R"({"stores": {"KvFaultMockStore": {"operations": {"getResultSet": {}}}}})");
    store = OpenStore();
    ASSERT_NE(store, nullptr);

    std::shared_ptr<KvStoreResultSet> resultSet = nullptr;
    EXPECT_EQ(store->GetResultSet(TestKey("k"), resultSet), Status::DATA_CORRUPTED);
    EXPECT_EQ(resultSet, nullptr);
    DataQuery query;
    query.KeyPrefix("k_");
    EXPECT_EQ(store->GetResultSet(query, resultSet), Status::DATA_CORRUPTED);
    EXPECT_EQ(resultSet, nullptr);
}

/**
 * @tc.name: KvFaultInject_ResultSetReadInterface_021
 * @tc.desc: resultSetRead fails the read methods and keeps Close usable.
 * @tc.type: FUNC
 */
HWTEST_F(KvFaultInjectTest, KvFaultInject_ResultSetReadInterface_021, TestSize.Level1)
{
    auto store = OpenStore();
    ASSERT_NE(store, nullptr);
    for (int i = 0; i < SEED_ENTRIES; i++) {
        ASSERT_EQ(store->Put(TestKey("k_" + std::to_string(i)), TestValue("v")), Status::SUCCESS);
    }
    CloseStore();
    WriteConfig(R"({"stores": {"KvFaultMockStore": {"operations": {"resultSetRead": {}}}}})");
    store = ReopenStore();
    ASSERT_NE(store, nullptr);

    std::shared_ptr<KvStoreResultSet> resultSet = nullptr;
    EXPECT_EQ(store->GetResultSet(TestKey("k_"), resultSet), Status::SUCCESS);
    ASSERT_NE(resultSet, nullptr);
    EXPECT_FALSE(resultSet->MoveToNext());
    EXPECT_FALSE(resultSet->MoveToFirst());
    EXPECT_FALSE(resultSet->IsFirst());
    EXPECT_EQ(resultSet->GetCount(), KvStoreResultSet::INVALID_COUNT);
    EXPECT_EQ(resultSet->GetPosition(), KvStoreResultSet::INVALID_POSITION);
    Entry entry;
    EXPECT_EQ(resultSet->GetEntry(entry), Status::DATA_CORRUPTED);
    EXPECT_EQ(resultSet->Close(), Status::SUCCESS);
}

/**
 * @tc.name: KvFaultInject_TransactionFamily_022
 * @tc.desc: the transaction family injects on the store transaction methods.
 * @tc.type: FUNC
 */
HWTEST_F(KvFaultInjectTest, KvFaultInject_TransactionFamily_022, TestSize.Level1)
{
    auto store = OpenStore();
    ASSERT_NE(store, nullptr);
    CloseStore();
    WriteConfig(R"({"stores": {"KvFaultMockStore": {"operations": {"transaction": {"count": 1}}}}})");
    store = OpenStore();
    ASSERT_NE(store, nullptr);

    EXPECT_EQ(store->StartTransaction(), Status::DATA_CORRUPTED);
    EXPECT_EQ(store->StartTransaction(), Status::SUCCESS);
    EXPECT_EQ(store->Commit(), Status::SUCCESS);
}

/**
 * @tc.name: KvFaultInject_CommitMethodLevel_023
 * @tc.desc: an injected Commit leaves the transaction uncommitted (AD-02).
 * @tc.type: FUNC
 */
HWTEST_F(KvFaultInjectTest, KvFaultInject_CommitMethodLevel_023, TestSize.Level1)
{
    auto store = OpenStore();
    ASSERT_NE(store, nullptr);
    CloseStore();
    WriteConfig(R"({"stores": {"KvFaultMockStore": {"methods": {"Commit": {"count": 1}}}}})");
    store = ReopenStore();
    ASSERT_NE(store, nullptr);

    ASSERT_EQ(store->StartTransaction(), Status::SUCCESS);
    ASSERT_EQ(store->Put(TestKey("k1"), TestValue("v1")), Status::SUCCESS);
    EXPECT_EQ(store->Commit(), Status::DATA_CORRUPTED);
    EXPECT_EQ(store->Rollback(), Status::SUCCESS);
    Value value;
    EXPECT_EQ(store->Get(TestKey("k1"), value), Status::KEY_NOT_FOUND);
}

/**
 * @tc.name: KvFaultInject_MethodLevelInterface_024
 * @tc.desc: method-name entries hit the listed method only.
 * @tc.type: FUNC
 */
HWTEST_F(KvFaultInjectTest, KvFaultInject_MethodLevelInterface_024, TestSize.Level1)
{
    auto store = OpenStore();
    ASSERT_NE(store, nullptr);
    CloseStore();
    WriteConfig(R"({"stores": {"KvFaultMockStore": {"methods": {"Backup": {"count": 1}}}}})");
    store = OpenStore();
    ASSERT_NE(store, nullptr);

    EXPECT_EQ(store->Backup("mock_backup", BASE_DIR), Status::DATA_CORRUPTED);
    EXPECT_NE(store->Backup("mock_backup", BASE_DIR), Status::DATA_CORRUPTED);
    EXPECT_EQ(store->Put(TestKey("k1"), TestValue("v1")), Status::SUCCESS);
}

/**
 * @tc.name: KvFaultInject_MethodOverridesCategory_025
 * @tc.desc: a per-method entry overrides the family entry (EX-6).
 * @tc.type: FUNC
 */
HWTEST_F(KvFaultInjectTest, KvFaultInject_MethodOverridesCategory_025, TestSize.Level1)
{
    auto store = OpenStore();
    ASSERT_NE(store, nullptr);
    CloseStore();
    WriteConfig(R"({"stores": {"KvFaultMockStore": {
        "operations": {"put": {"count": 2}}, "methods": {"Put": {"count": 1}}}}})");
    store = OpenStore();
    ASSERT_NE(store, nullptr);

    EXPECT_EQ(store->Put(TestKey("k1"), TestValue("v")), Status::DATA_CORRUPTED);
    EXPECT_EQ(store->Put(TestKey("k1"), TestValue("v")), Status::DATA_CORRUPTED);
    EXPECT_EQ(store->Put(TestKey("k1"), TestValue("v")), Status::DATA_CORRUPTED);
    EXPECT_EQ(store->Put(TestKey("k1"), TestValue("v")), Status::SUCCESS);
}

/**
 * @tc.name: KvFaultInject_NoConfigNoEffect_026
 * @tc.desc: no config file: every interface behaves as before.
 * @tc.type: FUNC
 */
HWTEST_F(KvFaultInjectTest, KvFaultInject_NoConfigNoEffect_026, TestSize.Level1)
{
    auto store = OpenStore();
    ASSERT_NE(store, nullptr);
    EXPECT_EQ(store->Put(TestKey("k1"), TestValue("v1")), Status::SUCCESS);
    Value value;
    EXPECT_EQ(store->Get(TestKey("k1"), value), Status::SUCCESS);
    EXPECT_EQ(value.ToString(), "v1");
}

/**
 * @tc.name: KvFaultInject_RecoverAfterRemove_027
 * @tc.desc: removing the config and reopening restores the behavior.
 * @tc.type: FUNC
 */
HWTEST_F(KvFaultInjectTest, KvFaultInject_RecoverAfterRemove_027, TestSize.Level1)
{
    auto store = OpenStore();
    ASSERT_NE(store, nullptr);
    CloseStore();
    WriteConfig(R"({"stores": {"KvFaultMockStore": {"operations": {"put": {}}}}})");
    store = OpenStore();
    ASSERT_NE(store, nullptr);
    EXPECT_EQ(store->Put(TestKey("k1"), TestValue("v1")), Status::DATA_CORRUPTED);
    CloseStore();
    RemoveConfig();
    store = OpenStore();
    ASSERT_NE(store, nullptr);
    EXPECT_EQ(store->Put(TestKey("k1"), TestValue("v1")), Status::SUCCESS);
}

/**
 * @tc.name: KvFaultInject_StoreIdTargetingInterface_028
 * @tc.desc: only the listed store of one directory is affected (BR-2).
 * @tc.type: FUNC
 */
HWTEST_F(KvFaultInjectTest, KvFaultInject_StoreIdTargetingInterface_028, TestSize.Level1)
{
    WriteConfig(R"({"stores": {"listed_store": {"operations": {"put": {}}}}})");
    auto listed = OpenStore("listed_store");
    ASSERT_NE(listed, nullptr);
    EXPECT_EQ(listed->Put(TestKey("k1"), TestValue("v1")), Status::DATA_CORRUPTED);

    auto unlisted = OpenStore("unlisted_store");
    ASSERT_NE(unlisted, nullptr);
    EXPECT_EQ(unlisted->Put(TestKey("k1"), TestValue("v1")), Status::SUCCESS);
}

/**
 * @tc.name: KvFaultInject_DeviceStoreType_029
 * @tc.desc: device-collaboration stores are covered by the same layer.
 * @tc.type: FUNC
 */
HWTEST_F(KvFaultInjectTest, KvFaultInject_DeviceStoreType_029, TestSize.Level1)
{
    auto store = OpenStore("device_mock_store", DEVICE_COLLABORATION);
    ASSERT_NE(store, nullptr);
    CloseStore();
    WriteConfig(R"({"stores": {"device_mock_store": {"operations": {"put": {"count": 1}}}}})");
    store = OpenStore("device_mock_store", DEVICE_COLLABORATION);
    ASSERT_NE(store, nullptr);

    EXPECT_EQ(store->Put(TestKey("k1"), TestValue("v1")), Status::DATA_CORRUPTED);
    Value value;
    EXPECT_EQ(store->Get(TestKey("k1"), value), Status::KEY_NOT_FOUND);
    EXPECT_EQ(store->Put(TestKey("k1"), TestValue("v2")), Status::SUCCESS);
}

/**
 * @tc.name: KvFaultInject_HitLogRateLimit_030
 * @tc.desc: many hits exercise the rate-limited log path safely.
 * @tc.type: FUNC
 */
HWTEST_F(KvFaultInjectTest, KvFaultInject_HitLogRateLimit_030, TestSize.Level1)
{
    WriteConfig(R"({"stores": {"KvFaultMockStore": {"operations": {"put": {}}}}})");
    KvFaultInjector injector(BASE_DIR, STORE_ID);
    for (int i = 0; i < RATE_LIMIT_CROSSING_HITS; i++) {
        EXPECT_TRUE(injector.Check(KvFaultOp::PUT));
    }
}

/**
 * @tc.name: KvFaultInject_ReopenKeepsUnchangedConfig_031
 * @tc.desc: an already-open store is unaffected by runtime config edits (BR-4).
 * @tc.type: FUNC
 */
HWTEST_F(KvFaultInjectTest, KvFaultInject_ReopenKeepsUnchangedConfig_031, TestSize.Level1)
{
    WriteConfig(R"({"stores": {"KvFaultMockStore": {"operations": {"put": {"count": 1}}}}})");
    auto store = OpenStore();
    ASSERT_NE(store, nullptr);
    EXPECT_EQ(store->Put(TestKey("k1"), TestValue("v1")), Status::DATA_CORRUPTED);
    EXPECT_EQ(store->Put(TestKey("k1"), TestValue("v2")), Status::SUCCESS);

    WriteConfig(R"({"stores": {"KvFaultMockStore": {"operations": {"get": {}}}}})");
    Value value;
    EXPECT_EQ(store->Get(TestKey("k1"), value), Status::SUCCESS);
    CloseStore();
    store = OpenStore();
    ASSERT_NE(store, nullptr);
    EXPECT_EQ(store->Get(TestKey("k1"), value), Status::DATA_CORRUPTED);
}

/**
 * @tc.name: KvFaultInject_CloseResultSetMethodLevel_032
 * @tc.desc: CloseResultSet is injectable only by name (BR-8).
 * @tc.type: FUNC
 */
HWTEST_F(KvFaultInjectTest, KvFaultInject_CloseResultSetMethodLevel_032, TestSize.Level1)
{
    auto store = OpenStore();
    ASSERT_NE(store, nullptr);
    ASSERT_EQ(store->Put(TestKey("k_1"), TestValue("v")), Status::SUCCESS);
    CloseStore();
    WriteConfig(R"({"stores": {"KvFaultMockStore": {"methods": {"CloseResultSet": {"count": 1}}}}})");
    store = ReopenStore();
    ASSERT_NE(store, nullptr);

    std::shared_ptr<KvStoreResultSet> resultSet = nullptr;
    EXPECT_EQ(store->GetResultSet(TestKey("k_"), resultSet), Status::SUCCESS);
    ASSERT_NE(resultSet, nullptr);
    EXPECT_TRUE(resultSet->MoveToNext());
    EXPECT_EQ(store->CloseResultSet(resultSet), Status::DATA_CORRUPTED);
    EXPECT_EQ(store->CloseResultSet(resultSet), Status::SUCCESS);
}
/**
 * @tc.name: KvFaultInject_CommentTolerated_033
 * @tc.desc: annotated configs (line/block/trailing comments) keep working.
 * @tc.type: FUNC
 */
HWTEST_F(KvFaultInjectTest, KvFaultInject_CommentTolerated_033, TestSize.Level1)
{
    WriteConfig(R"(// fault-injection drill config
{
    "stores": { /* single store */
        "KvFaultMockStore": {
            "operations": {
                "put": { "count": 2 } # inline remark
            }
        }
    }
}
// trailing remarks after the closing brace are tolerated too)");
    KvFaultInjector injector(BASE_DIR, STORE_ID);
    EXPECT_TRUE(injector.HasEntry());
    EXPECT_TRUE(injector.Check(KvFaultOp::PUT));
    EXPECT_TRUE(injector.Check(KvFaultOp::PUT));
    EXPECT_FALSE(injector.Check(KvFaultOp::PUT));
}

/**
 * @tc.name: KvFaultInject_CommentStringProtection_034
 * @tc.desc: comment markers inside string values are not stripped.
 * @tc.type: FUNC
 */
HWTEST_F(KvFaultInjectTest, KvFaultInject_CommentStringProtection_034, TestSize.Level1)
{
    WriteConfig(R"({"stores": {"KvFault//MockStore": {"operations": {"put": {"count": 1}}}}})");
    KvFaultInjector injector(BASE_DIR, STORE_ID);
    EXPECT_FALSE(injector.HasEntry());

    KvFaultInjector quoted(BASE_DIR, "KvFault//MockStore");
    EXPECT_TRUE(quoted.HasEntry());
    EXPECT_TRUE(quoted.Check(KvFaultOp::PUT));
    EXPECT_FALSE(quoted.Check(KvFaultOp::PUT));
}

/**
 * @tc.name: KvFaultInject_ParseEdgeBranches_035
 * @tc.desc: malformed params, unknown op keys and missing stores key degrade safely.
 * @tc.type: FUNC
 */
HWTEST_F(KvFaultInjectTest, KvFaultInject_ParseEdgeBranches_035, TestSize.Level1)
{
    WriteConfig(R"({"stores": {"KvFaultMockStore": {"operations": {
        "put": {"count": "three"}, "bogus": {"count": 1},
        "get": {"count": 1}, "delete": {"probability": "high"},
        "transaction": {"count": 10000000000000000000},
        "getResultSet": {"probability": 10000000000000000000}}}}})");
    KvFaultInjector injector(BASE_DIR, STORE_ID);
    EXPECT_TRUE(injector.HasEntry());
    EXPECT_TRUE(injector.Check(KvFaultOp::GET));
    EXPECT_FALSE(injector.Check(KvFaultOp::PUT));
    EXPECT_FALSE(injector.Check(KvFaultOp::DELETE));
    EXPECT_FALSE(injector.Check(KvFaultOp::TRANSACTION));
    EXPECT_FALSE(injector.Check(KvFaultOp::GET_RESULT_SET));

    WriteConfig(R"({"stores": {"KvFaultMockStore": {"operations": {"put": {"probability": -10}}}}})");
    KvFaultInjector negative(BASE_DIR, STORE_ID);
    EXPECT_FALSE(negative.HasEntry());

    WriteConfig(R"({"stores": {"KvFaultMockStore": {"methods": {"Backup": 7}}}})");
    KvFaultInjector nonObject(BASE_DIR, STORE_ID);
    EXPECT_FALSE(nonObject.HasEntry());

    WriteConfig(R"({"databases": {"x": {}}})");
    KvFaultInjector noStores(BASE_DIR, STORE_ID);
    EXPECT_FALSE(noStores.HasEntry());

    WriteConfig(R"({"stores": {"KvFaultMockStore": {"open": {"count": "x"}}}})");
    KvFaultInjector badOpen(BASE_DIR, STORE_ID);
    EXPECT_FALSE(badOpen.HasEntry());
}

/**
 * @tc.name: KvFaultInject_ParseShapeMismatch_037
 * @tc.desc: valid JSON with wrong node shapes degrades safely.
 * @tc.type: FUNC
 */
HWTEST_F(KvFaultInjectTest, KvFaultInject_ParseShapeMismatch_037, TestSize.Level1)
{
    WriteConfig("[1, 2, 3]");
    KvFaultInjector arrayRoot(BASE_DIR, STORE_ID);
    EXPECT_FALSE(arrayRoot.HasEntry());

    WriteConfig("123");
    KvFaultInjector numberRoot(BASE_DIR, STORE_ID);
    EXPECT_FALSE(numberRoot.HasEntry());

    WriteConfig(R"({"stores": 5})");
    KvFaultInjector storesNotObject(BASE_DIR, STORE_ID);
    EXPECT_FALSE(storesNotObject.HasEntry());

    WriteConfig(R"({"stores": {"KvFaultMockStore": 7}})");
    KvFaultInjector storeNotObject(BASE_DIR, STORE_ID);
    EXPECT_FALSE(storeNotObject.HasEntry());

    WriteConfig(R"({"stores": {"KvFaultMockStore": {"operations": 5}}})");
    KvFaultInjector operationsNotObject(BASE_DIR, STORE_ID);
    EXPECT_FALSE(operationsNotObject.HasEntry());
}

/**
 * @tc.name: KvFaultInject_ParseEdgeComments_036
 * @tc.desc: unterminated comments, escaped quotes and oversized files degrade safely.
 * @tc.type: FUNC
 */
HWTEST_F(KvFaultInjectTest, KvFaultInject_ParseEdgeComments_036, TestSize.Level1)
{
    WriteConfig("/* unterminated");
    KvFaultInjector unterminated(BASE_DIR, STORE_ID);
    EXPECT_FALSE(unterminated.HasEntry());

    WriteConfig("{\"stores\": {\"KvFault\\\"MockStore\": {\"operations\": {\"put\": {\"count\": 1}}}}}");
    KvFaultInjector escaped(BASE_DIR, "KvFault\"MockStore");
    EXPECT_TRUE(escaped.HasEntry());
    EXPECT_TRUE(escaped.Check(KvFaultOp::PUT));

    std::string big = "{\"stores\": {\"";
    big.append(1100 * 1024, 'a');
    big += "\": {}}}";
    WriteConfig(big);
    KvFaultInjector oversized(BASE_DIR, STORE_ID);
    EXPECT_FALSE(oversized.HasEntry());
}
}
