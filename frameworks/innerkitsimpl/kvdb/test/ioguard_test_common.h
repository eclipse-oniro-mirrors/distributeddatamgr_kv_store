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
#ifndef IOGUARD_TEST_COMMON_H
#define IOGUARD_TEST_COMMON_H

#include <gtest/gtest.h>
#include <unistd.h>
#include <fcntl.h>
#include <cerrno>
#include <cstring>
#include <cstdio>
#include <memory>
#include <string>
#include <sys/wait.h>

#include "sqlite3sym.h"

#include "distributed_kv_data_manager.h"
#include "single_kvstore.h"
#include "types.h"
#include "store_errno.h"

namespace IoguardTestCommon {
// Bring kv types (Options/Key/Value/SingleKvStore/Status/...) into this namespace only,
// so the header does not leak them into every including translation unit.
using namespace OHOS::DistributedKv;

// io_guard is a process-global sqlite config (sqlite3_config(SQLITE_CONFIG_IO_GUARD, 1)).
// Once enabled, every sqlite-opened fd in the process is FD-protected (write/close -> EPERM).
// So a probe sqlite db opened directly in the test reflects the global latch state without
// reaching into kv_store libs internals (libs stays untouched).

constexpr const char *BASE_DIR = "/data/service/el1/public/database/KvIoGuardTest";
constexpr const char *TEST_APP_ID = "KvIoGuardTest";
constexpr const char *PROBE_DB = "/data/test/kv_ioguard_probe.db";

constexpr int UNIXFILE_FD_OFFSET = sizeof(void *) * 3;
constexpr int EXIT_CHILD_FD_FAIL = 101;
constexpr int EXIT_CHILD_WRITE_FAIL = 102;
constexpr int EXIT_EXEC_FAIL = 127;
constexpr mode_t LOG_FILE_MODE = 0644;

struct ProbeDb {
    sqlite3 *db = nullptr;
    int fd = -1;
};

inline int ExtractFdFromFile(sqlite3_file *pFile)
{
    if (pFile == nullptr) {
        return -1;
    }
    const char *base = reinterpret_cast<const char *>(pFile);
    return *reinterpret_cast<const int *>(base + UNIXFILE_FD_OFFSET);
}

inline ProbeDb OpenProbe()
{
    ProbeDb p;
    if (sqlite3_open(PROBE_DB, &p.db) != SQLITE_OK || p.db == nullptr) {
        return p;
    }
    sqlite3_file *pFile = nullptr;
    if (sqlite3_file_control(p.db, "main", SQLITE_FCNTL_FILE_POINTER, &pFile) == SQLITE_OK && pFile != nullptr) {
        p.fd = ExtractFdFromFile(pFile);
    }
    return p;
}

inline void CloseProbe(ProbeDb &p)
{
    if (p.db != nullptr) {
        sqlite3_close(p.db);
        p.db = nullptr;
    }
    p.fd = -1;
}

inline void AssertFdNotProtected()
{
    ProbeDb p = OpenProbe();
    ASSERT_GE(p.fd, 0);
    // Operate on a dup() copy: the fd is owned by sqlite, so closing the original here would
    // make sqlite3_close() close it a second time and trip fdsan. The copy shares the file
    // description, so write/close semantics still reflect the io_guard state.
    int dupFd = dup(p.fd);
    ASSERT_GE(dupFd, 0);
    const char *data = "garbage";
    // Append instead of overwriting the sqlite header to avoid corrupting the probe db.
    ASSERT_NE(lseek(dupFd, 0, SEEK_END), -1);
    EXPECT_NE(write(dupFd, data, std::strlen(data)), -1) << "write should succeed (not protected)";
    EXPECT_NE(close(dupFd), -1) << "close should succeed (not protected)";
    CloseProbe(p); // sqlite owns p.fd and closes it exactly once
}

inline void AssertFdProtected()
{
    ProbeDb p = OpenProbe();
    ASSERT_GE(p.fd, 0);
    const char *data = "garbage";
    EXPECT_EQ(write(p.fd, data, std::strlen(data)), -1) << "write should fail (EPERM)";
    EXPECT_EQ(errno, EPERM);
    EXPECT_EQ(close(p.fd), -1) << "close should fail (EPERM)";
    EXPECT_EQ(errno, EPERM);
    CloseProbe(p);
}

inline Options KvOptions()
{
    // createIfMissing(true)/encrypt(false)/autoSync(false) keep their defaults.
    Options options;
    options.securityLevel = S1;
    options.area = EL1;
    options.kvStoreType = SINGLE_VERSION;
    options.role = OWNER;
    options.baseDir = BASE_DIR;
    options.syncable = false; // default is true; single-process test disables sync
    return options;
}

inline std::shared_ptr<SingleKvStore> OpenKvStore(const std::string &storeIdName)
{
    DistributedKvDataManager manager;
    AppId appId = { TEST_APP_ID };
    StoreId storeId = { storeIdName };
    (void)manager.DeleteKvStore(appId, storeId, BASE_DIR);
    std::shared_ptr<SingleKvStore> kvStore = nullptr;
    Status s = manager.GetSingleKvStore(KvOptions(), appId, storeId, kvStore);
    return (s == SUCCESS) ? kvStore : nullptr;
}

inline void CloseAllKv()
{
    DistributedKvDataManager manager;
    AppId appId = { TEST_APP_ID };
    (void)manager.CloseAllKvStore(appId);
}

inline void DeleteKvByName(const std::string &storeIdName)
{
    DistributedKvDataManager manager;
    AppId appId = { TEST_APP_ID };
    StoreId storeId = { storeIdName };
    (void)manager.DeleteKvStore(appId, storeId, BASE_DIR);
}

inline void CrudBasic(const std::shared_ptr<SingleKvStore> &store, const std::string &k, const std::string &v)
{
    ASSERT_NE(store, nullptr);
    Key key(k);
    Value value(v);
    EXPECT_EQ(store->Put(key, value), SUCCESS);
    Value out;
    EXPECT_EQ(store->Get(key, out), SUCCESS);
    EXPECT_EQ(out.ToString(), v);
    EXPECT_EQ(store->Delete(key), SUCCESS);
}

// Child-side of RunChildTest: redirect output to log, then exec the test binary.
// Never returns on success (exec replaces the process), _exit on failure.
inline void RunChildExec(const char *envKey, const char *filter, const char *testBinary,
    const std::string &logPath)
{
    setenv(envKey, "1", 1);
    int logFd = open(logPath.c_str(), O_WRONLY | O_CREAT | O_TRUNC, LOG_FILE_MODE);
    if (logFd >= 0) {
        dup2(logFd, STDOUT_FILENO);
        dup2(logFd, STDERR_FILENO);
        close(logFd);
    }
    std::string filterArg = std::string("--gtest_filter=") + filter;
    execl(testBinary, testBinary, filterArg.c_str(), nullptr);
    _exit(EXIT_EXEC_FAIL);
}

// Wait for the child and map its exit status to pass/fail (exit code 0).
inline bool WaitChildExit0(pid_t pid)
{
    int status = 0;
    waitpid(pid, &status, 0);
    if (!WIFEXITED(status)) {
        return false;
    }
    return WEXITSTATUS(status) == 0;
}

inline bool RunChildTest(const char *envKey, const char *filter, const char *testBinary)
{
    std::string logPath = "/data/test/" + std::string(envKey) + ".log";
    pid_t pid = fork();
    if (pid < 0) {
        return false;
    }
    if (pid == 0) {
        RunChildExec(envKey, filter, testBinary, logPath);
    }
    return WaitChildExit0(pid);
}
} // namespace IoguardTestCommon
#endif // IOGUARD_TEST_COMMON_H
