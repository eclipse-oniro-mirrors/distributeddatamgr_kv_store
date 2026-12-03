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

#include <gmock/gmock.h>
#include <gtest/gtest.h>
#include <chrono>
#include <thread>

#include "isync_interface.h"
#include "log_print.h"
#include "meta_data.h"
#include "platform_specific.h"
#include "time_helper.h"

using namespace testing::ext;
using namespace testing;
using namespace DistributedDB;

namespace {
// Mirror of TimeHelper non-constexpr static members to avoid ODR-use link errors.
constexpr Timestamp K_INVALID_TIMESTAMP = 0;
constexpr Timestamp K_ZERO_LAST_LOCAL_TIME = 0;
constexpr Timestamp K_ZERO_MAX_TIMESTAMP = 0;

// Monotonic time is in microseconds; the timestamp is in 100ns units, so the
// conversion factor is 10 (same value as TimeHelper::TO_100_NS).
constexpr uint64_t K_MICROSECOND_TO_HUNDRED_NS = 10;

// Sleep intervals used to guarantee a non-zero monotonic delta between calls.
constexpr uint64_t K_SHORT_SLEEP_US = 100;       // 100us
constexpr uint64_t K_REGRESSION_SLEEP_US = 5000; // 5ms

// Minimal ISyncInterface mock: only GetMaxTimestamp is exercised by TimeHelper::Initialize.
class MockSyncInterface : public ISyncInterface {
public:
    using KeyType = DistributedDB::Key;
    using ValueType = DistributedDB::Value;
    using KeyMap = std::map<KeyType, ValueType>;
    using KeyVec = std::vector<KeyType>;
    MOCK_METHOD(int, GetInterfaceType, (), (const, override));
    MOCK_METHOD(void, IncRefCount, (), (override));
    MOCK_METHOD(void, DecRefCount, (), (override));
    MOCK_METHOD(std::vector<uint8_t>, GetIdentifier, (), (const, override));
    MOCK_METHOD(std::vector<uint8_t>, GetDualTupleIdentifier, (), (const, override));
    MOCK_METHOD(void, GetMaxTimestamp, (Timestamp &stamp), (const, override));
    MOCK_METHOD(int, GetMetaData, (const KeyType &key, ValueType &value), (const, override));
    MOCK_METHOD(int, GetMetaDataByPrefixKey, (const KeyType &keyPrefix, KeyMap &data), (const, override));
    MOCK_METHOD(int, PutMetaData, (const KeyType &key, const ValueType &value, bool isInTransaction), (override));
    MOCK_METHOD(int, DeleteMetaData, (const KeyVec &keys), (override));
    MOCK_METHOD(int, DeleteMetaDataByPrefixKey, (const KeyType &keyPrefix), (const, override));
    MOCK_METHOD(int, GetAllMetaKeys, (KeyVec &keys), (const, override));
    MOCK_METHOD(const DBProperties &, GetDbProperties, (), (const, override));
    MOCK_METHOD(int, GetSecurityOption, (SecurityOption &option), (const, override));
    MOCK_METHOD(int, IsSupportSubscribe, (), (const, override));
    MOCK_METHOD(DistributedDB::Property, GetProperty, (), (const, override));
    MOCK_METHOD(void, GetDBInfo, (DBInfo &dbInfo), (const, override));
};

class DistributedDBTimeHelperTest : public testing::Test {
public:
    static void SetUpTestCase(void);
    static void TearDownTestCase(void);
    void SetUp();
    void TearDown();

protected:
    // Initialize TimeHelper with a mocked storage (GetMaxTimestamp returns K_ZERO_MAX_TIMESTAMP)
    // and a real Metadata. After Init, the caller can adjust offset/lastLocalTime to steer
    // GetTime() into the normal or regression branch.
    void InitTimeHelper();
    // Force currentLocalTime below lastLocalTime by raising lastLocalTime above any plausible
    // currentLocalTime (currentSysTime*100ns + offset). Returns the lastLocalTime baseline.
    Timestamp ForceRegressionBranch();
    std::shared_ptr<Metadata> metadata_;
    TimeHelper timeHelper_;
    MockSyncInterface mockStorage_;
};

void DistributedDBTimeHelperTest::SetUpTestCase(void) {}

void DistributedDBTimeHelperTest::TearDownTestCase(void) {}

void DistributedDBTimeHelperTest::SetUp()
{
    metadata_ = std::make_shared<Metadata>();
    ASSERT_NE(metadata_, nullptr);
}

void DistributedDBTimeHelperTest::TearDown()
{
    metadata_ = nullptr;
}

void DistributedDBTimeHelperTest::InitTimeHelper()
{
    // GetMaxTimestamp is the only storage call on the Initialize() path; return zero so the
    // virtualSysTime > maxItemTime branch is taken and Initialize does not touch DB.
    EXPECT_CALL(mockStorage_, GetMaxTimestamp(_))
        .WillRepeatedly(SetArgReferee<0>(K_ZERO_MAX_TIMESTAMP));
    ASSERT_EQ(timeHelper_.Initialize(&mockStorage_, metadata_), E_OK);
}

Timestamp DistributedDBTimeHelperTest::ForceRegressionBranch()
{
    // Raise lastLocalTime above any plausible currentLocalTime so the next GetTime hits the
    // regression branch (currentLocalTime <= lastLocalTime). SetLastLocalTime only increases,
    // so BASE_OFFSET (10000 year in 100ns) is safely above currentSysTime.
    Timestamp lastLocalTime = TimeHelper::BASE_OFFSET;
    metadata_->SetLastLocalTime(lastLocalTime);
    return lastLocalTime;
}
} // namespace

/**
  * @tc.name: TimeHelperTest001
  * @tc.desc: Verify GetTime returns currentLocalTime and updates lastLocalTime on the normal path
  *           (currentLocalTime > lastLocalTime and within BUFFER_VALID_TIME).
  * @tc.type: FUNC
  * @tc.author: zqq
  */
HWTEST_F(DistributedDBTimeHelperTest, TimeHelperTest001, TestSize.Level0)
{
    /**
     * @tc.steps: step1. Initialize TimeHelper with a zero max timestamp and default offset.
     * @tc.expected: step1. Init succeeds.
     */
    ASSERT_NO_FATAL_FAILURE(InitTimeHelper());
    /**
     * @tc.steps: step2. Call GetTime twice with a small delay between calls.
     * @tc.expected: step2. Both calls return valid timestamps and the second is >= the first.
     */
    Timestamp t1 = timeHelper_.GetTime();
    EXPECT_NE(t1, K_INVALID_TIMESTAMP);
    std::this_thread::sleep_for(std::chrono::microseconds(K_SHORT_SLEEP_US));
    Timestamp t2 = timeHelper_.GetTime();
    EXPECT_NE(t2, K_INVALID_TIMESTAMP);
    EXPECT_GE(t2, t1);
}

/**
  * @tc.name: TimeHelperTest002
  * @tc.desc: Regression guard for deltaTime unit bug. When system time goes backwards
  *           (currentLocalTime <= lastLocalTime), GetTime advances lastLocalTime by the monotonic
  *           delta converted to 100ns units (deltaTime * TO_100_NS), not by the raw microsecond value.
  *           Previously the missing conversion caused a 10x underestimate and broke monotonicity.
  * @tc.type: FUNC
  * @tc.author: zqq
  */
HWTEST_F(DistributedDBTimeHelperTest, TimeHelperTest002, TestSize.Level0)
{
    /**
     * @tc.steps: step1. Initialize TimeHelper.
     */
    ASSERT_NO_FATAL_FAILURE(InitTimeHelper());
    /**
     * @tc.steps: step2. Force the regression branch by raising lastLocalTime above currentLocalTime.
     * @tc.expected: step2. lastLocalTime baseline is set to BASE_OFFSET.
     */
    Timestamp lastLocalTime = ForceRegressionBranch();
    EXPECT_EQ(metadata_->GetLastLocalTime(), lastLocalTime);
    /**
     * @tc.steps: step3. Sleep briefly to guarantee a non-zero monotonic delta, then call GetTime.
     * @tc.expected: step3. GetTime returns a value greater than lastLocalTime (regression branch
     *                   advanced by monotonic delta in 100ns units).
     */
    Timestamp monoBefore = TimeHelper::GetMonotonicTime();
    ASSERT_NE(monoBefore, K_INVALID_TIMESTAMP);
    std::this_thread::sleep_for(std::chrono::microseconds(K_REGRESSION_SLEEP_US));
    Timestamp result = timeHelper_.GetTime();
    EXPECT_GT(result, lastLocalTime) << "regression branch must advance lastLocalTime";
    /**
     * @tc.steps: step4. Verify the advance amount is at least the sleep interval converted to 100ns.
     *                   The old buggy code used deltaTime in microseconds directly, so a 5ms sleep
     *                   produced only ~5000 (us) instead of ~50000 (100ns). The correct 100ns advance
     *                   must be at least sleepUs * K_MICROSECOND_TO_HUNDRED_NS.
     */
    Timestamp actualAdvance = result - lastLocalTime;
    Timestamp expectedMinAdvance = K_REGRESSION_SLEEP_US * K_MICROSECOND_TO_HUNDRED_NS;
    EXPECT_GE(actualAdvance, expectedMinAdvance)
        << "deltaTime must be converted from us to 100ns (x" << K_MICROSECOND_TO_HUNDRED_NS
        << "); old bug used raw us delta and produced ~" << K_REGRESSION_SLEEP_US;
    /**
     * @tc.steps: step5. Sanity check: the 100ns advance must exceed the raw microsecond delta
     *                   (which is what the buggy code produced); otherwise the unit bug is present.
     *                   The monotonic delta is at least the sleep interval, so the correct 100ns
     *                   advance (>= sleepUs*10) must be strictly greater than the us delta (>= sleepUs).
     */
    Timestamp monoAfter = TimeHelper::GetMonotonicTime();
    ASSERT_NE(monoAfter, K_INVALID_TIMESTAMP);
    Timestamp monotonicDeltaUs = (monoAfter > monoBefore) ? (monoAfter - monoBefore) : K_ZERO_LAST_LOCAL_TIME;
    EXPECT_GT(actualAdvance, monotonicDeltaUs)
        << "100ns advance must exceed raw us delta; otherwise the unit bug is present";
}

/**
  * @tc.name: TimeHelperTest003
  * @tc.desc: Verify monotonic strict-increase across consecutive regression-branch calls.
  *           Two back-to-back GetTime calls under the regression branch must return strictly
  *           increasing timestamps, since each advances lastLocalTime by a non-zero monotonic delta.
  * @tc.type: FUNC
  * @tc.author: zqq
  */
HWTEST_F(DistributedDBTimeHelperTest, TimeHelperTest003, TestSize.Level0)
{
    /**
     * @tc.steps: step1. Initialize TimeHelper and force the regression branch.
     */
    ASSERT_NO_FATAL_FAILURE(InitTimeHelper());
    Timestamp lastLocalTime = ForceRegressionBranch();
    /**
     * @tc.steps: step2. Call GetTime twice in a row with a small delay.
     * @tc.expected: step2. Both return strictly increasing timestamps (> lastLocalTime, r2 > r1).
     */
    Timestamp r1 = timeHelper_.GetTime();
    EXPECT_GT(r1, lastLocalTime);
    std::this_thread::sleep_for(std::chrono::microseconds(K_SHORT_SLEEP_US));
    Timestamp r2 = timeHelper_.GetTime();
    EXPECT_GT(r2, r1) << "timestamps must be strictly monotonic across regression-branch calls";
}
