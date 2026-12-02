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
#define LOG_TAG "IoGuardTest"
#include <filesystem>

#include "ioguard_test_common.h"
#include "log_print.h"

using namespace testing::ext;
using namespace OHOS::DistributedKv;
using namespace IoguardTestCommon;

namespace {
constexpr const char *TEST_BINARY = "/data/test/IoguardTest";
} // namespace

class IoguardTest : public testing::Test {
public:
    static void SetUpTestCase(void)
    {
        std::error_code ec;
        std::filesystem::create_directories(BASE_DIR, ec);
        unlink(PROBE_DB);
    }
    static void TearDownTestCase(void)
    {
        CloseAllKv();
        unlink(PROBE_DB);
    }
    void SetUp(void)
    {
        CloseAllKv();
        std::error_code ec;
        std::filesystem::create_directories(BASE_DIR, ec);
        unlink(PROBE_DB);
    }
    void TearDown(void)
    {
        CloseAllKv();
        unlink(PROBE_DB);
    }
};

// ===== Default state =====

/**
 * @tc.name: Kv_IoGuard_Default_NotProtected_001
 * @tc.desc: Verify default state without EnableIOGuard: CRUD works and fd not protected.
 * @tc.type: FUNC
 */
HWTEST_F(IoguardTest, Kv_IoGuard_Default_NotProtected_001, TestSize.Level1)
{
    auto store = OpenKvStore("default_store");
    ASSERT_NE(store, nullptr);
    CrudBasic(store, "k_default", "v_default");
    AssertFdNotProtected();
    CloseAllKv();
}

// ===== Enable then protected =====

/**
 * @tc.name: Kv_IoGuard_Enable_Protected_001
 * @tc.desc: Verify fd protected, multi-kvstore and latch lifecycle after EnableIOGuard.
 * @tc.type: FUNC
 */
HWTEST_F(IoguardTest, Kv_IoGuard_Enable_Protected_001, TestSize.Level1)
{
    DeleteKvByName("ioguard_protected");
    DeleteKvByName("ioguard_a");
    DeleteKvByName("ioguard_b");
    DeleteKvByName("ioguard_latch_a");
    DeleteKvByName("ioguard_latch_b");
    EXPECT_TRUE(RunChildTest("KVIOGUARD_CHILD", "IoguardTest.Kv_IoGuard_Protected_Child_001", TEST_BINARY));
    EXPECT_TRUE(RunChildTest("KVIOGUARD_MULTI_CHILD", "IoguardTest.Kv_IoGuard_MultiKv_Child_001", TEST_BINARY));
    EXPECT_TRUE(RunChildTest("KVIOGUARD_LATCH_CHILD", "IoguardTest.Kv_IoGuard_Latch_Child_001", TEST_BINARY));
    DeleteKvByName("ioguard_protected");
    DeleteKvByName("ioguard_a");
    DeleteKvByName("ioguard_b");
    DeleteKvByName("ioguard_latch_a");
    DeleteKvByName("ioguard_latch_b");
}

/**
 * @tc.name: Kv_IoGuard_Protected_Child_001
 * @tc.desc: Verify fd protected after EnableIOGuard.
 * @tc.type: FUNC
 */
HWTEST_F(IoguardTest, Kv_IoGuard_Protected_Child_001, TestSize.Level1)
{
    if (getenv("KVIOGUARD_CHILD") == nullptr) {
        GTEST_SKIP() << "skipped in parent";
    }
    ASSERT_EQ(DistributedKvDataManager::EnableIOGuard(), SUCCESS);
    // authorized kvstore writes still work under io_guard
    auto store = OpenKvStore("ioguard_protected");
    ASSERT_NE(store, nullptr);
    CrudBasic(store, "k1", "v1");
    // fd is protected (write/close -> EPERM)
    AssertFdProtected();
    CloseAllKv();
    DeleteKvByName("ioguard_protected");
}

// ===== Latch: open then enable fails =====

/**
 * @tc.name: Kv_IoGuard_Latch_OpenThenEnableFail_001
 * @tc.desc: Verify EnableIOGuard returns DB_ERROR when store already opened.
 * @tc.type: FUNC
 */
HWTEST_F(IoguardTest, Kv_IoGuard_Latch_OpenThenEnableFail_001, TestSize.Level1)
{
    auto storeA = OpenKvStore("ioguard_latch_a");
    ASSERT_NE(storeA, nullptr);
    CrudBasic(storeA, "ka", "va");
    EXPECT_EQ(DistributedKvDataManager::EnableIOGuard(), DB_ERROR) << "enable should fail (latched)";
    // store opened AFTER failed enable still works normally (not blocked/corrupted)
    auto storeB = OpenKvStore("ioguard_latch_b");
    ASSERT_NE(storeB, nullptr);
    CrudBasic(storeB, "kb", "vb");
    AssertFdNotProtected();
    CloseAllKv();
    DeleteKvByName("ioguard_latch_a");
    DeleteKvByName("ioguard_latch_b");
}

/**
 * @tc.name: Kv_IoGuard_MultiKv_Child_001
 * @tc.desc: Verify multi-kvstore CRUD and fd protected after EnableIOGuard.
 * @tc.type: FUNC
 */
HWTEST_F(IoguardTest, Kv_IoGuard_MultiKv_Child_001, TestSize.Level1)
{
    if (getenv("KVIOGUARD_MULTI_CHILD") == nullptr) {
        GTEST_SKIP() << "skipped in parent";
    }
    ASSERT_EQ(DistributedKvDataManager::EnableIOGuard(), SUCCESS);
    auto storeA = OpenKvStore("ioguard_a");
    ASSERT_NE(storeA, nullptr);
    CrudBasic(storeA, "ka", "va");
    auto storeB = OpenKvStore("ioguard_b");
    ASSERT_NE(storeB, nullptr);
    CrudBasic(storeB, "kb", "vb");
    AssertFdProtected();
    CloseAllKv();
    DeleteKvByName("ioguard_a");
    DeleteKvByName("ioguard_b");
}

/**
 * @tc.name: Kv_IoGuard_Latch_Child_001
 * @tc.desc: Verify io_guard latch lifecycle: one-shot re-enable and fork reset.
 * @tc.type: FUNC
 */
HWTEST_F(IoguardTest, Kv_IoGuard_Latch_Child_001, TestSize.Level1)
{
    if (getenv("KVIOGUARD_LATCH_CHILD") == nullptr) {
        GTEST_SKIP() << "skipped in parent";
    }
    DeleteKvByName("ioguard_latch_a");
    DeleteKvByName("ioguard_latch_b");

    // (1) one-shot latch: enable succeeds, re-enable fails, A+B CRUD normal, fd protected
    ASSERT_EQ(DistributedKvDataManager::EnableIOGuard(), SUCCESS);
    auto storeA = OpenKvStore("ioguard_latch_a");
    ASSERT_NE(storeA, nullptr);
    CrudBasic(storeA, "ka", "va");
    EXPECT_EQ(DistributedKvDataManager::EnableIOGuard(), DB_ERROR)
        << "second enable should fail (latched)";
    auto storeB = OpenKvStore("ioguard_latch_b");
    ASSERT_NE(storeB, nullptr);
    CrudBasic(storeB, "kb", "vb");
    AssertFdProtected();
    CloseAllKv();

    // (2) fork resets latch: grandchild write succeeds
    pid_t pid = fork();
    ASSERT_GE(pid, 0) << "fork failed";
    if (pid == 0) {
        ProbeDb p = OpenProbe();
        if (p.fd < 0) {
            _exit(EXIT_CHILD_FD_FAIL);
        }
        const char *data = "child";
        if (write(p.fd, data, std::strlen(data)) == -1) {
            _exit(EXIT_CHILD_WRITE_FAIL);
        }
        _exit(0);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    ASSERT_TRUE(WIFEXITED(status));
    EXPECT_EQ(WEXITSTATUS(status), 0) << "grandchild write should succeed after fork (latch reset)";

    DeleteKvByName("ioguard_latch_a");
    DeleteKvByName("ioguard_latch_b");
}
