/*
 * Copyright (c) 2021 Huawei Device Co., Ltd.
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

#ifndef DISTRIBUTEDDB_LOG_PRINT_H
#define DISTRIBUTEDDB_LOG_PRINT_H

#include <cinttypes>
#include <cstdarg>
#include <cstdio>
#include <memory>
#include <shared_mutex>
#include <mutex>
#include <string>
#include <atomic>

namespace DistributedDB {
constexpr const char *LOG_TAG_KV = "DistributedDB";

// Log event id for LOG_ONCE. Each enum value binds to one independent log point and controls that
// the log is printed at most once per process. New events must be added before BUTT.
enum class LogEvent {
    INVALID_EVENT = 0, // Reserved, not bound to any log point
    EVENT_OPEN_CONFIG_FILE_FAILED, // Failed to open config file in DataDonationUtils::ReadJsonFromFile
    BUTT // Sentinel of the event count, must be kept at the last position
};

class Logger {
public:
    enum class Level {
        LEVEL_DEBUG,
        LEVEL_INFO,
        LEVEL_WARN,
        LEVEL_ERROR,
        LEVEL_FATAL
    };
    Logger() = default;
    virtual ~Logger() {};
    static std::shared_ptr<Logger> GetInstance();
    static void DeleteInstance();
    static void Log(Level level, const std::string &tag, const char *func, int line, const char *format, ...);
    // Print the log only once per process for the given event
    static void LogOnce(LogEvent event, Level level, const std::string &tag, const char *func, int line,
        const char *format, ...);
    // Returns true only at the first occurrence of the given event and marks it as occurred
    static bool IsFirstLogEvent(LogEvent event);
    // for test
    static void SetInstanceDestroyed(bool isDestroyed);
    static void ResetLogOnceEvents();

private:
    virtual void Print(Level level, const std::string &tag, const std::string &msg) = 0;
    static void LogV(Level level, const std::string &tag, const char *func, int line, const char *format,
        va_list argList);
    static void PreparePrivateLog(const char *format, std::string &outStrFormat);
    static std::shared_ptr<Logger> logHandler;
    static std::shared_mutex logMutex;
    static std::atomic<bool> instanceDestroyed;
    static const std::string PRIVATE_TAG;
};

#define NO_LOG(...) // No log in normal and release. Used for convenience when deep debugging
#define LOGD(...) Logger::Log(Logger::Level::LEVEL_DEBUG, LOG_TAG_KV, __FUNCTION__, __LINE__, __VA_ARGS__)
#define LOGI(...) Logger::Log(Logger::Level::LEVEL_INFO, LOG_TAG_KV, __FUNCTION__, __LINE__, __VA_ARGS__)
#define LOGW(...) Logger::Log(Logger::Level::LEVEL_WARN, LOG_TAG_KV, __FUNCTION__, __LINE__, __VA_ARGS__)
#define LOGE(...) Logger::Log(Logger::Level::LEVEL_ERROR, LOG_TAG_KV, __FUNCTION__, __LINE__, __VA_ARGS__)
#define LOGF(...) Logger::Log(Logger::Level::LEVEL_FATAL, LOG_TAG_KV, __FUNCTION__, __LINE__, __VA_ARGS__)

// Print the log only once per process. 'event' is a DistributedDB::LogEvent value bound to the log point
#define LOG_DEBUG_ONCE(event, ...) \
    Logger::LogOnce(event, Logger::Level::LEVEL_DEBUG, LOG_TAG_KV, __FUNCTION__, __LINE__, __VA_ARGS__)
#define LOG_INFO_ONCE(event, ...) \
    Logger::LogOnce(event, Logger::Level::LEVEL_INFO, LOG_TAG_KV, __FUNCTION__, __LINE__, __VA_ARGS__)
#define LOG_WARN_ONCE(event, ...) \
    Logger::LogOnce(event, Logger::Level::LEVEL_WARN, LOG_TAG_KV, __FUNCTION__, __LINE__, __VA_ARGS__)
#define LOG_ERROR_ONCE(event, ...) \
    Logger::LogOnce(event, Logger::Level::LEVEL_ERROR, LOG_TAG_KV, __FUNCTION__, __LINE__, __VA_ARGS__)
#define LOG_FATAL_ONCE(event, ...) \
    Logger::LogOnce(event, Logger::Level::LEVEL_FATAL, LOG_TAG_KV, __FUNCTION__, __LINE__, __VA_ARGS__)
} // namespace DistributedDB

#endif // DISTRIBUTEDDB_LOG_PRINT_H
