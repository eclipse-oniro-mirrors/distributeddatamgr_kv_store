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
#define LOG_TAG "IoGuardPerfTest"
#include <algorithm>
#include <chrono>
#include <fstream>
#include <filesystem>
#include <vector>

#include "ioguard_test_common.h"
#include "log_print.h"

using namespace testing::ext;
using namespace OHOS::DistributedKv;
using namespace IoguardTestCommon;

namespace {
constexpr const char *TEST_BINARY = "/data/test/IoguardPerfTest";
constexpr const char *PERF_RESULT_FILE = "/data/test/kv_ioguard_perf_guarded.txt";
constexpr const char *PERF_BASE_RESULT_FILE = "/data/test/kv_ioguard_perf_baseline.txt";
constexpr double PERF_DEGRADE_LIMIT = 1.1;

// ===== Performance helpers =====

struct PerfResult {
    double putAvg;
    double getAvg;
    double updateAvg;
    double deleteAvg;
};

double SafeDivide(double numerator, double denominator)
{
    if (denominator == 0.0) {
        return 0.0;
    }
    return numerator / denominator;
}

double Median3(double a, double b, double c)
{
    return std::max(std::min(a, b), std::min(std::max(a, b), c));
}

double ElapsedUs(std::chrono::steady_clock::time_point begin, std::chrono::steady_clock::time_point end, int count)
{
    auto total = std::chrono::duration_cast<std::chrono::microseconds>(end - begin).count();
    return SafeDivide(static_cast<double>(total), static_cast<double>(count));
}

bool WritePerfResult(const char *path, const PerfResult &r)
{
    std::ofstream ofs(path);
    if (!ofs.is_open()) {
        return false;
    }
    ofs << r.putAvg << " " << r.getAvg << " " << r.updateAvg << " " << r.deleteAvg;
    ofs.close();
    return true;
}

bool ReadPerfResult(const char *path, PerfResult &r)
{
    std::ifstream ifs(path);
    if (!ifs.is_open()) {
        return false;
    }
    return static_cast<bool>(ifs >> r.putAvg >> r.getAvg >> r.updateAvg >> r.deleteAvg);
}

void WarmupCrud(const std::shared_ptr<SingleKvStore> &store)
{
    constexpr int warmupN = 100;
    for (int i = 0; i < warmupN; i++) {
        store->Put(Key("warm_" + std::to_string(i)), Value("warm"));
    }
    for (int i = 0; i < warmupN; i++) {
        Value out;
        store->Get(Key("warm_" + std::to_string(i)), out);
        store->Put(Key("warm_" + std::to_string(i)), Value("warm2"));
        store->Delete(Key("warm_" + std::to_string(i)));
    }
}

PerfResult MeasureCrud(const std::shared_ptr<SingleKvStore> &store, int preLoad, int n)
{
    WarmupCrud(store);
    for (int i = 0; i < preLoad; i++) {
        store->Put(Key(std::to_string(i)), Value(std::to_string(i)));
    }
    auto begin = std::chrono::steady_clock::now();
    for (int i = preLoad; i < preLoad + n; i++) {
        store->Put(Key(std::to_string(i)), Value(std::to_string(i)));
    }
    auto end = std::chrono::steady_clock::now();
    PerfResult r;
    r.putAvg = ElapsedUs(begin, end, n);

    int total = preLoad + n;
    begin = std::chrono::steady_clock::now();
    for (int i = 0; i < n; i++) {
        Value out;
        store->Get(Key(std::to_string(i % total)), out);
    }
    end = std::chrono::steady_clock::now();
    r.getAvg = ElapsedUs(begin, end, n);

    // update: overwrite existing keys in [0, n) (Put on already-existing keys)
    begin = std::chrono::steady_clock::now();
    for (int i = 0; i < n; i++) {
        store->Put(Key(std::to_string(i)), Value(std::to_string(i + 1)));
    }
    end = std::chrono::steady_clock::now();
    r.updateAvg = ElapsedUs(begin, end, n);

    begin = std::chrono::steady_clock::now();
    for (int i = preLoad; i < preLoad + n; i++) {
        store->Delete(Key(std::to_string(i)));
    }
    end = std::chrono::steady_clock::now();
    r.deleteAvg = ElapsedUs(begin, end, n);
    return r;
}
} // namespace

constexpr int PERF_PRE_LOAD = 20000;
constexpr int PERF_N = 2000;

class IoguardPerfTest : public testing::Test {
public:
    static void SetUpTestCase(void)
    {
        std::error_code ec;
        std::filesystem::create_directories(BASE_DIR, ec);
    }
    static void TearDownTestCase(void)
    {
        CloseAllKv();
    }
    void SetUp(void)
    {
        CloseAllKv();
        std::error_code ec;
        std::filesystem::create_directories(BASE_DIR, ec);
    }
    void TearDown(void)
    {
        CloseAllKv();
    }
};

// ===== Performance degradation =====

/**
 * @tc.name: Kv_IoGuard_Perf_Degrade_001
 * @tc.desc: Verify perf degrade within 10% by comparing median of alternating child rounds.
 * @tc.type: PERF
 */
HWTEST_F(IoguardPerfTest, Kv_IoGuard_Perf_Degrade_001, TestSize.Level1)
{
    constexpr int perfRounds = 3;
    DeleteKvByName("ioguard_perf");
    unlink(PERF_RESULT_FILE);
    unlink(PERF_BASE_RESULT_FILE);

    // Alternate baseline and guarded children across several rounds. Thermal throttling on
    // long runs slows the CPU progressively: whichever mode runs later would look slower and
    // trip the limit. Alternating samples both modes evenly over the same time axis, and the
    // median discards one-off spikes (background task, page-cache eviction).
    PerfResult baseRounds[perfRounds];
    PerfResult guardRounds[perfRounds];
    for (int i = 0; i < perfRounds; i++) {
        ASSERT_TRUE(RunChildTest("KVIOGUARD_PERF_BASE_CHILD", "IoguardPerfTest.Kv_IoGuard_Perf_Child_001",
            TEST_BINARY)) << "baseline perf child failed, round " << i;
        ASSERT_TRUE(ReadPerfResult(PERF_BASE_RESULT_FILE, baseRounds[i])) <<
            "cannot read baseline result file, round " << i;
        ASSERT_TRUE(RunChildTest("KVIOGUARD_PERF_CHILD", "IoguardPerfTest.Kv_IoGuard_Perf_Child_001",
            TEST_BINARY)) << "guarded perf child failed, round " << i;
        ASSERT_TRUE(ReadPerfResult(PERF_RESULT_FILE, guardRounds[i])) <<
            "cannot read guarded result file, round " << i;
        ZLOGI("perf round %{public}d: base put=%{public}.2fus, guarded put=%{public}.2fus", i,
              baseRounds[i].putAvg, guardRounds[i].putAvg);
    }

    PerfResult base;
    PerfResult guarded;
    base.putAvg = Median3(baseRounds[0].putAvg, baseRounds[1].putAvg, baseRounds[2].putAvg);
    base.getAvg = Median3(baseRounds[0].getAvg, baseRounds[1].getAvg, baseRounds[2].getAvg);
    base.updateAvg = Median3(baseRounds[0].updateAvg, baseRounds[1].updateAvg, baseRounds[2].updateAvg);
    base.deleteAvg = Median3(baseRounds[0].deleteAvg, baseRounds[1].deleteAvg, baseRounds[2].deleteAvg);
    guarded.putAvg = Median3(guardRounds[0].putAvg, guardRounds[1].putAvg, guardRounds[2].putAvg);
    guarded.getAvg = Median3(guardRounds[0].getAvg, guardRounds[1].getAvg, guardRounds[2].getAvg);
    guarded.updateAvg = Median3(guardRounds[0].updateAvg, guardRounds[1].updateAvg, guardRounds[2].updateAvg);
    guarded.deleteAvg = Median3(guardRounds[0].deleteAvg, guardRounds[1].deleteAvg, guardRounds[2].deleteAvg);

    ZLOGI("perf: N=%{public}d, pre_load=%{public}d, rounds=%{public}d", PERF_N, PERF_PRE_LOAD, perfRounds);
    ZLOGI("put: baseline=%{public}.2fus, guarded=%{public}.2fus, ratio=%{public}.2f",
          base.putAvg, guarded.putAvg, SafeDivide(guarded.putAvg, base.putAvg));
    ZLOGI("get: baseline=%{public}.2fus, guarded=%{public}.2fus, ratio=%{public}.2f",
          base.getAvg, guarded.getAvg, SafeDivide(guarded.getAvg, base.getAvg));
    ZLOGI("update: baseline=%{public}.2fus, guarded=%{public}.2fus, ratio=%{public}.2f",
          base.updateAvg, guarded.updateAvg, SafeDivide(guarded.updateAvg, base.updateAvg));
    ZLOGI("delete: baseline=%{public}.2fus, guarded=%{public}.2fus, ratio=%{public}.2f",
          base.deleteAvg, guarded.deleteAvg, SafeDivide(guarded.deleteAvg, base.deleteAvg));

    EXPECT_LE(SafeDivide(guarded.putAvg, base.putAvg), PERF_DEGRADE_LIMIT) <<
        "put degradation exceeds limit";
    EXPECT_LE(SafeDivide(guarded.getAvg, base.getAvg), PERF_DEGRADE_LIMIT) <<
        "get degradation exceeds limit";
    EXPECT_LE(SafeDivide(guarded.updateAvg, base.updateAvg), PERF_DEGRADE_LIMIT) <<
        "update degradation exceeds limit";
    EXPECT_LE(SafeDivide(guarded.deleteAvg, base.deleteAvg), PERF_DEGRADE_LIMIT) <<
        "delete degradation exceeds limit";
    DeleteKvByName("ioguard_perf");
}

/**
 * @tc.name: Kv_IoGuard_Perf_Child_001
 * @tc.desc: Child runs CRUD in baseline or guarded mode with a discard round for cold-start.
 * @tc.type: PERF
 */
HWTEST_F(IoguardPerfTest, Kv_IoGuard_Perf_Child_001, TestSize.Level1)
{
    const bool isGuarded = getenv("KVIOGUARD_PERF_CHILD") != nullptr;
    const bool isBaseline = getenv("KVIOGUARD_PERF_BASE_CHILD") != nullptr;
    if (!isGuarded && !isBaseline) {
        GTEST_SKIP() << "skipped in parent";
    }
    DeleteKvByName("ioguard_perf");
    if (isGuarded) {
        ASSERT_EQ(DistributedKvDataManager::EnableIOGuard(), SUCCESS);
    }
    auto store = OpenKvStore("ioguard_perf");
    ASSERT_NE(store, nullptr);
    // Discard one full round before the measured round: on a freshly booted device the first
    // round is dominated by cold-start effects (CPU frequency ramp-up, page-cache misses,
    // first sqlite initialization) and can exceed the degrade limit without any real io_guard
    // cost. The throwaway round heats up the code path; the second round is the measured one.
    (void)MeasureCrud(store, PERF_PRE_LOAD, PERF_N);
    auto result = MeasureCrud(store, PERF_PRE_LOAD, PERF_N);

    const char *mode = isGuarded ? "guarded" : "baseline";
    ZLOGI("perf %s: N=%{public}d, pre_load=%{public}d", mode, PERF_N, PERF_PRE_LOAD);
    ZLOGI("perf %s: put=%{public}.2fus, get=%{public}.2fus, update=%{public}.2fus, delete=%{public}.2fus",
          mode, result.putAvg, result.getAvg, result.updateAvg, result.deleteAvg);

    const char *path = isGuarded ? PERF_RESULT_FILE : PERF_BASE_RESULT_FILE;
    ASSERT_TRUE(WritePerfResult(path, result)) << "cannot open result file for writing: " << path;
    CloseAllKv();
    DeleteKvByName("ioguard_perf");
}
