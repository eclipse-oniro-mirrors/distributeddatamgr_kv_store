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

#include <gtest/gtest.h>

#include <string>
#include <thread>
#include <vector>

#include "log_print.h"

using namespace testing::ext;
using namespace DistributedDB;

class DistributedDBLogPrintTest : public testing::Test {
public:
    static void SetUpTestCase(void);
    static void TearDownTestCase(void);
    void SetUp() override;
    void TearDown() override;
};

void DistributedDBLogPrintTest::SetUpTestCase(void) {}

void DistributedDBLogPrintTest::TearDownTestCase(void) {}

void DistributedDBLogPrintTest::SetUp()
{
    Logger::ResetLogOnceEvents();
}

void DistributedDBLogPrintTest::TearDown()
{
    Logger::SetInstanceDestroyed(false);
}

/**
  * @tc.name: IsFirstLogEventOutOfRange001
  * @tc.desc: IsFirstLogEvent returns true for out-of-range event id (degrade to normal logging)
  * @tc.type: FUNC
  * @tc.require:
  * @tc.author:
  */
HWTEST_F(DistributedDBLogPrintTest, IsFirstLogEventOutOfRange001, TestSize.Level1)
{
    LogEvent badEvent = static_cast<LogEvent>(999);
    EXPECT_TRUE(Logger::IsFirstLogEvent(badEvent));
    EXPECT_TRUE(Logger::IsFirstLogEvent(badEvent));
}

/**
  * @tc.name: IsFirstLogEventButt002
  * @tc.desc: IsFirstLogEvent returns true for BUTT sentinel (out-of-range)
  * @tc.type: FUNC
  * @tc.require:
  * @tc.author:
  */
HWTEST_F(DistributedDBLogPrintTest, IsFirstLogEventButt002, TestSize.Level1)
{
    EXPECT_TRUE(Logger::IsFirstLogEvent(LogEvent::BUTT));
}

/**
  * @tc.name: IsFirstLogEventFirstAndSecond003
  * @tc.desc: IsFirstLogEvent returns true on first occurrence, false on subsequent
  * @tc.type: FUNC
  * @tc.require:
  * @tc.author:
  */
HWTEST_F(DistributedDBLogPrintTest, IsFirstLogEventFirstAndSecond003, TestSize.Level1)
{
    EXPECT_TRUE(Logger::IsFirstLogEvent(LogEvent::INVALID_EVENT));
    EXPECT_FALSE(Logger::IsFirstLogEvent(LogEvent::INVALID_EVENT));
}

/**
  * @tc.name: IsFirstLogEventMultiEvent004
  * @tc.desc: Different event ids are independent
  * @tc.type: FUNC
  * @tc.require:
  * @tc.author:
  */
HWTEST_F(DistributedDBLogPrintTest, IsFirstLogEventMultiEvent004, TestSize.Level1)
{
    EXPECT_TRUE(Logger::IsFirstLogEvent(LogEvent::INVALID_EVENT));
    EXPECT_TRUE(Logger::IsFirstLogEvent(LogEvent::EVENT_OPEN_CONFIG_FILE_FAILED));
    EXPECT_FALSE(Logger::IsFirstLogEvent(LogEvent::INVALID_EVENT));
    EXPECT_FALSE(Logger::IsFirstLogEvent(LogEvent::EVENT_OPEN_CONFIG_FILE_FAILED));
}

/**
  * @tc.name: LogOnceNullFormatNotConsume005
  * @tc.desc: LogOnce with nullptr format returns without consuming the event
  * @tc.type: FUNC
  * @tc.require:
  * @tc.author:
  */
HWTEST_F(DistributedDBLogPrintTest, LogOnceNullFormatNotConsume005, TestSize.Level1)
{
    Logger::LogOnce(LogEvent::INVALID_EVENT, Logger::Level::LEVEL_INFO, LOG_TAG_KV,
        __FUNCTION__, __LINE__, nullptr);
    EXPECT_TRUE(Logger::IsFirstLogEvent(LogEvent::INVALID_EVENT));
}

/**
  * @tc.name: LogOnceConsumeAndRepeat006
  * @tc.desc: LogOnce first call consumes the event, second call is a no-op
  * @tc.type: FUNC
  * @tc.require:
  * @tc.author:
  */
HWTEST_F(DistributedDBLogPrintTest, LogOnceConsumeAndRepeat006, TestSize.Level1)
{
    Logger::LogOnce(LogEvent::INVALID_EVENT, Logger::Level::LEVEL_INFO, LOG_TAG_KV,
        __FUNCTION__, __LINE__, "first log %d", 1);
    EXPECT_FALSE(Logger::IsFirstLogEvent(LogEvent::INVALID_EVENT));
    Logger::LogOnce(LogEvent::INVALID_EVENT, Logger::Level::LEVEL_INFO, LOG_TAG_KV,
        __FUNCTION__, __LINE__, "second log %d", 2);
}

/**
  * @tc.name: LogOnceConcurrent008
  * @tc.desc: Concurrent LogOnce calls with same event — only one consumes the event
  * @tc.type: FUNC
  * @tc.require:
  * @tc.author:
  */
HWTEST_F(DistributedDBLogPrintTest, LogOnceConcurrent008, TestSize.Level1)
{
    std::vector<std::thread> threads;
    for (int i = 0; i < 8; ++i) {
        threads.emplace_back([]() {
            Logger::LogOnce(LogEvent::INVALID_EVENT, Logger::Level::LEVEL_INFO,
                LOG_TAG_KV, __FUNCTION__, __LINE__, "concurrent log once");
        });
    }
    for (auto &t : threads) {
        t.join();
    }
    EXPECT_FALSE(Logger::IsFirstLogEvent(LogEvent::INVALID_EVENT));
}
