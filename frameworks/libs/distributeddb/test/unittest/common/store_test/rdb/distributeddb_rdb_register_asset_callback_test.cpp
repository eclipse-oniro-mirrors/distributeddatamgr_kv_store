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

#include "rdb_general_ut.h"
#include "db_errno.h"
#include "relational_store_delegate_impl.h"
#include "sqlite_relational_store.h"
#include "sqlite_relational_store_connection.h"

#ifdef USE_DISTRIBUTEDDB_CLOUD
using namespace testing::ext;
using namespace DistributedDB;
using namespace DistributedDBUnitTest;

namespace {
// Lightweight fixture: only init one delegate so that the RegisterAssetDownloadFailCallback cases
// run in a small binary instead of the heavy cloud sync suite.
class DistributedDBRDBRegisterAssetCallbackTest : public RDBGeneralUt {
public:
    void SetUp() override
    {
        RDBGeneralUt::SetUp();
        EXPECT_EQ(BasicUnitTest::InitDelegate(info1_, "dev1"), E_OK);
    }
    void TearDown() override
    {
        RDBGeneralUt::TearDown();
    }
protected:
    StoreInfo info1_ = {USER_ID, APP_ID, STORE_ID_1};
};

/**
 * @tc.name: RegisterAssetDownloadFailCallbackTest001
 * @tc.desc: Test register asset download fail callback on uninitialized store/connection/delegate.
 * @tc.type: FUNC
 * @tc.author: ztx
 */
HWTEST_F(DistributedDBRDBRegisterAssetCallbackTest, RegisterAssetDownloadFailCallbackTest001, TestSize.Level0)
{
    AssetDownloadFailCallback callback = [](const std::string &, const ErrorDetail &) {};
    // store is not opened, cloudSyncer_ is not initialized
    SQLiteRelationalStore store;
    EXPECT_EQ(store.RegisterAssetDownloadFailCallback(callback), -E_INVALID_DB);
    // connection holds no store
    SQLiteRelationalStoreConnection connection(nullptr);
    EXPECT_EQ(connection.RegisterAssetDownloadFailCallback(callback), -E_INVALID_CONNECTION);
    // delegate holds no connection
    RelationalStoreDelegateImpl delegate;
    EXPECT_EQ(delegate.RegisterAssetDownloadFailCallback(callback), DB_ERROR);
}

/**
 * @tc.name: RegisterAssetDownloadFailCallbackTest002
 * @tc.desc: Test register asset download fail callback on an opened store through the delegate.
 * @tc.type: FUNC
 * @tc.author: ztx
 */
HWTEST_F(DistributedDBRDBRegisterAssetCallbackTest, RegisterAssetDownloadFailCallbackTest002, TestSize.Level0)
{
    auto delegate = GetDelegate(info1_);
    ASSERT_NE(delegate, nullptr);
    AssetDownloadFailCallback callback = [](const std::string &, const ErrorDetail &) {};
    // the opened store owns a cloud syncer, so registration succeeds end to end
    EXPECT_EQ(delegate->RegisterAssetDownloadFailCallback(callback), OK);
}

/**
 * @tc.name: RegisterAssetDownloadFailCallbackTest003
 * @tc.desc: Test delegate maps the inner connection error to DB_ERROR when registering fails.
 * @tc.type: FUNC
 * @tc.author: ztx
 */
HWTEST_F(DistributedDBRDBRegisterAssetCallbackTest, RegisterAssetDownloadFailCallbackTest003, TestSize.Level0)
{
    // the connection has no store, so the inner call returns -E_INVALID_CONNECTION
    SQLiteRelationalStoreConnection connection(nullptr);
    RelationalStoreDelegateImpl delegate(&connection, "invalidPath");
    AssetDownloadFailCallback callback = [](const std::string &, const ErrorDetail &) {};
    // the delegate logs the inner error and maps it to DB_ERROR
    EXPECT_EQ(delegate.RegisterAssetDownloadFailCallback(callback), DB_ERROR);
}
}
#endif // USE_DISTRIBUTEDDB_CLOUD
