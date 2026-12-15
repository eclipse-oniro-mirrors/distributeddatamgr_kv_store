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

/*
 * Fuzz target scope
 *
 * Unlike the per-interface fuzzers under test/fuzztest, each named after a
 * single API and calling it once with freshly generated arguments, this target
 * replays a stateful sequence of DistributedKvDataManager and KvStore
 * operations. Every step is selected from the fuzzer input, so one store
 * instance keeps its state across steps (opened stores, entries, transactions,
 * subscriptions, backup files) and the call order itself is part of the fuzzed
 * surface. The goal is to reach order-dependent behaviour that single-call
 * fuzzers cannot cover, and to check that the backend cleans up correctly when
 * a call fails halfway through.
 *
 * Covered interfaces
 *
 * DistributedKvDataManager:
 *   GetSingleKvStore, GetAllKvStoreId, CloseKvStore, CloseAllKvStore,
 *   DeleteKvStore, DeleteAllKvStore, RegisterKvStoreServiceDeathRecipient,
 *   UnRegisterKvStoreServiceDeathRecipient, SetExecutors, PutSwitch, GetSwitch,
 *   SubscribeSwitchData, UnsubscribeSwitchData.
 *
 * SingleKvStore / DeviceKvStore:
 *   Put, PutBatch, Get, GetEntry, Delete, DeleteBatch, StartTransaction,
 *   Commit, Rollback, GetEntries, GetResultSet, GetCount, GetStoreId,
 *   GetSecurityLevel, IsSchemaStore, SetSyncParam, GetSyncParam,
 *   SetCapabilityEnabled, SetCapabilityRange, SubscribeKvStore,
 *   UnSubscribeKvStore, SubscribeWithQuery, UnsubscribeWithQuery, Sync,
 *   RegisterSyncCallback, UnRegisterSyncCallback, Backup, Restore,
 *   DeleteBackup, RemoveDeviceData, GetDeviceEntries.
 *
 * KvStoreResultSet:
 *   GetCount, GetPosition, GetEntry, MoveToFirst, MoveToLast, MoveToNext,
 *   MoveToPrevious, MoveToPosition, IsFirst, IsLast, IsBeforeFirst,
 *   IsAfterLast, CloseResultSet.
 */

#include "kvstoreoperation_fuzzer.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <climits>
#include <cstdio>
#include <map>
#include <memory>
#include <string>
#include <sys/stat.h>
#include <vector>

#include "distributed_kv_data_manager.h"
#include "fuzzer/FuzzedDataProvider.h"

using namespace OHOS::DistributedKv;

namespace OHOS {
namespace {
constexpr char DATABASE_ROOT[] = "/data/service/el1/public/database/";
constexpr char BACKUP_PREFIX[] = "backup";
constexpr char APP_PREFIX[] = "app";
constexpr char STORE_PREFIX[] = "store";
constexpr char KEY_PREFIX[] = "key";
constexpr char VALUE_PREFIX[] = "value";
constexpr char QUERY_PREFIX[] = "query";
constexpr char FIELD_PREFIX[] = "field";
constexpr char DEVICE_PREFIX[] = "device";
constexpr char LABEL_PREFIX[] = "label";
constexpr char KEY_DIR_NAME[] = "key";
constexpr char KVDB_DIR_NAME[] = "kvdb";
constexpr char FALLBACK_TOKEN[] = "seed";
constexpr char SINGLE_SUFFIX[] = "single";
constexpr char DEVICE_SUFFIX[] = "device";

constexpr size_t BITS_PER_BYTE = CHAR_BIT;
constexpr size_t DOUBLE_SCALE = 2;
constexpr size_t MIN_EXECUTOR_COUNT = 1;
constexpr size_t SMALL_GROUP_SIZE = sizeof(KEY_DIR_NAME) - MIN_EXECUTOR_COUNT;
constexpr size_t NAME_LIMIT = BITS_PER_BYTE * SMALL_GROUP_SIZE;
constexpr size_t VALUE_LIMIT = NAME_LIMIT * DOUBLE_SCALE;
constexpr size_t MAX_SEED_ENTRIES = SMALL_GROUP_SIZE * DOUBLE_SCALE;
constexpr size_t MAX_BATCH_ENTRIES = MAX_SEED_ENTRIES;
constexpr size_t MAX_DEVICE_COUNT = 4;
constexpr size_t MAX_OPERATION_COUNT = 48;
constexpr size_t MAX_RESULT_SET_STEPS = 10;
constexpr size_t MAX_ENTRY_CACHE = BITS_PER_BYTE * DOUBLE_SCALE;
constexpr size_t MAX_EXECUTOR_COUNT = 4;
constexpr uint32_t MAX_SYNC_DELAY_MS = 1024;
constexpr int DIRECTORY_MODE = S_IRWXU | S_IRWXG | S_IROTH | S_IXOTH;
constexpr int RELATIVE_MOVE_BOUND = static_cast<int>(SMALL_GROUP_SIZE);
constexpr int RELATIVE_MOVE_MIN = -RELATIVE_MOVE_BOUND;
constexpr int RESULT_SET_POSITION_MIN = -static_cast<int>(MIN_EXECUTOR_COUNT);
constexpr int RESULT_SET_POSITION_MAX = static_cast<int>(MAX_BATCH_ENTRIES);
constexpr uint16_t SWITCH_LENGTH_LOW = static_cast<uint16_t>(BITS_PER_BYTE);
constexpr uint16_t SWITCH_LENGTH_MIDDLE = static_cast<uint16_t>(BITS_PER_BYTE * DOUBLE_SCALE);
constexpr uint16_t SWITCH_LENGTH_HIGH = static_cast<uint16_t>(BITS_PER_BYTE * SMALL_GROUP_SIZE);

enum class StoreKind : size_t {
    SINGLE = 0,
    DEVICE,
    COUNT,
};

enum class Operation : size_t {
    MANAGER_GET_SINGLE_KV_STORE = 0,
    MANAGER_GET_ALL_KV_STORE_ID,
    MANAGER_CLOSE_KV_STORE,
    MANAGER_CLOSE_ALL_KV_STORE,
    MANAGER_DELETE_KV_STORE,
    MANAGER_DELETE_ALL_KV_STORE,
    MANAGER_REGISTER_DEATH_RECIPIENT,
    MANAGER_UN_REGISTER_DEATH_RECIPIENT,
    MANAGER_SET_EXECUTORS,
    MANAGER_PUT_SWITCH,
    MANAGER_GET_SWITCH,
    MANAGER_SUBSCRIBE_SWITCH_DATA,
    MANAGER_UNSUBSCRIBE_SWITCH_DATA,
    STORE_PUT,
    STORE_GET,
    STORE_PUT_BATCH,
    STORE_DELETE,
    STORE_DELETE_BATCH,
    STORE_START_TRANSACTION,
    STORE_COMMIT,
    STORE_ROLLBACK,
    STORE_GET_ENTRIES_BY_PREFIX,
    STORE_GET_ENTRIES_BY_QUERY,
    STORE_GET_RESULT_SET_BY_PREFIX,
    STORE_GET_RESULT_SET_BY_QUERY,
    STORE_WALK_RESULT_SET,
    STORE_CLOSE_RESULT_SET,
    STORE_GET_COUNT,
    STORE_SUBSCRIBE_KV_STORE,
    STORE_UN_SUBSCRIBE_KV_STORE,
    STORE_BACKUP,
    STORE_RESTORE,
    STORE_DELETE_BACKUP,
    STORE_GET_SECURITY_LEVEL,
    STORE_SET_SYNC_PARAM,
    STORE_GET_SYNC_PARAM,
    STORE_SET_CAPABILITY_ENABLED,
    STORE_SET_CAPABILITY_RANGE,
    STORE_SUBSCRIBE_WITH_QUERY,
    STORE_UNSUBSCRIBE_WITH_QUERY,
    STORE_SYNC_WITH_DELAY,
    STORE_SYNC_WITH_QUERY,
    STORE_SYNC_WITH_QUERY_RETRY,
    STORE_REGISTER_SYNC_CALLBACK,
    STORE_UN_REGISTER_SYNC_CALLBACK,
    STORE_REMOVE_DEVICE_DATA,
    STORE_GET_DEVICE_ENTRIES,
    COUNT,
};

enum class QueryKind : size_t {
    EMPTY = 0,
    PREFIX,
    RESET_PREFIX,
    FILTERED,
    IN_KEYS,
    DEVICE_SCOPED,
    COMPARE,
    COUNT,
};

enum class ResultSetMove : size_t {
    FIRST = 0,
    LAST,
    NEXT,
    PREVIOUS,
    RELATIVE,
    ABSOLUTE,
    COUNT,
};

enum class CleanupTarget : size_t {
    ROOT = 0,
    KVDB,
    KEY_DIR,
    COUNT,
};

enum class SyncModeKind : size_t {
    PULL = 0,
    PUSH,
    PUSH_PULL,
    COUNT,
};

enum class SubscribeKind : size_t {
    LOCAL = 0,
    REMOTE,
    CLOUD,
    ALL,
    COUNT,
};

enum class SwitchLengthKind : size_t {
    BITS8 = 0,
    BITS16,
    BITS24,
    COUNT,
};

constexpr size_t STORE_KIND_COUNT = static_cast<size_t>(StoreKind::COUNT);

constexpr size_t ToIndex(StoreKind kind)
{
    return static_cast<size_t>(kind);
}

const char *StoreSuffix(StoreKind kind)
{
    return kind == StoreKind::SINGLE ? SINGLE_SUFFIX : DEVICE_SUFFIX;
}

KvStoreType GetStoreType(StoreKind kind)
{
    return kind == StoreKind::SINGLE ? KvStoreType::SINGLE_VERSION : KvStoreType::DEVICE_COLLABORATION;
}

SyncMode GetSyncMode(SyncModeKind kind)
{
    switch (kind) {
        case SyncModeKind::PULL:
            return SyncMode::PULL;
        case SyncModeKind::PUSH:
            return SyncMode::PUSH;
        case SyncModeKind::PUSH_PULL:
        default:
            return SyncMode::PUSH_PULL;
    }
}

SubscribeType GetSubscribeType(SubscribeKind kind)
{
    switch (kind) {
        case SubscribeKind::LOCAL:
            return SubscribeType::SUBSCRIBE_TYPE_LOCAL;
        case SubscribeKind::REMOTE:
            return SubscribeType::SUBSCRIBE_TYPE_REMOTE;
        case SubscribeKind::CLOUD:
            return SubscribeType::SUBSCRIBE_TYPE_CLOUD;
        case SubscribeKind::ALL:
        default:
            return SubscribeType::SUBSCRIBE_TYPE_ALL;
    }
}

uint16_t GetSwitchLength(SwitchLengthKind kind)
{
    switch (kind) {
        case SwitchLengthKind::BITS8:
            return SWITCH_LENGTH_LOW;
        case SwitchLengthKind::BITS16:
            return SWITCH_LENGTH_MIDDLE;
        case SwitchLengthKind::BITS24:
        default:
            return SWITCH_LENGTH_HIGH;
    }
}

std::string SanitizeToken(const std::string &value)
{
    std::string result;
    result.reserve(value.size());
    for (char ch : value) {
        unsigned char uch = static_cast<unsigned char>(ch);
        result.push_back(std::isalnum(uch) ? static_cast<char>(std::tolower(uch)) : '_');
    }
    return result;
}

class TestObserver final : public KvStoreObserver {
public:
    void OnChange(const ChangeNotification &changeNotification) override
    {
        ++changeCount_;
        lastInsertCount_ = changeNotification.GetInsertEntries().size();
    }

    void OnChange(const DataOrigin &origin, Keys &&keys) override
    {
        ++dataOriginCount_;
        lastOrigin_ = origin.origin;
        lastKeyBucketSize_ = keys[OP_INSERT].size() + keys[OP_UPDATE].size() + keys[OP_DELETE].size();
    }

    void OnSwitchChange(const SwitchNotification &notification) override
    {
        ++switchCount_;
        lastSwitchValue_ = notification.data.value;
    }

private:
    size_t changeCount_ = 0;
    size_t dataOriginCount_ = 0;
    size_t switchCount_ = 0;
    size_t lastInsertCount_ = 0;
    size_t lastKeyBucketSize_ = 0;
    int32_t lastOrigin_ = 0;
    uint32_t lastSwitchValue_ = 0;
};

class TestSyncCallback final : public KvStoreSyncCallback {
public:
    void SyncCompleted(const std::map<std::string, Status> &results) override
    {
        lastResultCount_ = results.size();
    }

    void SyncCompleted(const std::map<std::string, Status> &results, uint64_t sequenceId) override
    {
        lastResultCount_ = results.size();
        lastSequenceId_ = sequenceId;
    }

private:
    size_t lastResultCount_ = 0;
    uint64_t lastSequenceId_ = 0;
};

class TestDeathRecipient final : public KvStoreDeathRecipient {
public:
    void OnRemoteDied() override
    {
        ++deathCount_;
    }

private:
    size_t deathCount_ = 0;
};

class KvStoreFuzzContext {
public:
    explicit KvStoreFuzzContext(FuzzedDataProvider &provider) : provider_(provider)
    {
        seed_ = ConsumeToken(NAME_LIMIT, FALLBACK_TOKEN);
        observer_ = std::make_shared<TestObserver>();
        syncCallback_ = std::make_shared<TestSyncCallback>();
        deathRecipient_ = std::make_shared<TestDeathRecipient>();
        resultSetOwner_ = StoreKind::SINGLE;

        for (size_t index = 0; index < STORE_KIND_COUNT; ++index) {
            const auto kind = static_cast<StoreKind>(index);
            appIds_[index].appId = BuildScopedName(APP_PREFIX, kind, index);
            storeIds_[index].storeId = BuildScopedName(STORE_PREFIX, kind, index);
            baseDirs_[index] = std::string(DATABASE_ROOT) + appIds_[index].appId;
            backupFiles_[index] = BuildScopedName(BACKUP_PREFIX, kind, index);
            options_[index] = BuildOptions(kind, baseDirs_[index]);
            (void)mkdir(baseDirs_[index].c_str(), DIRECTORY_MODE);
            EnsureStore(kind);
        }
    }

    ~KvStoreFuzzContext()
    {
        TearDown();
    }

    void Run()
    {
        const size_t operationCount = provider_.ConsumeIntegralInRange<size_t>(1, MAX_OPERATION_COUNT);
        for (size_t step = 0; step < operationCount; ++step) {
            DispatchOperation(ConsumeEnum<Operation>(Operation::COUNT));
        }
    }

private:
    using StorePtr = std::shared_ptr<SingleKvStore>;

    template<typename Enum>
    Enum ConsumeEnum(Enum countValue)
    {
        const auto maxValue = static_cast<size_t>(countValue) - 1;
        return static_cast<Enum>(provider_.ConsumeIntegralInRange<size_t>(0, maxValue));
    }

    std::string ConsumeToken(size_t limit, const char *fallback)
    {
        auto token = SanitizeToken(provider_.ConsumeRandomLengthString(limit));
        if (token.empty()) {
            token = fallback;
        }
        return token;
    }

    std::string BuildScopedName(const char *prefix, StoreKind kind, size_t salt)
    {
        return seed_ + "_" + prefix + "_" + StoreSuffix(kind) + "_" + std::to_string(salt);
    }

    std::string JoinPath(const std::string &base, const char *tail) const
    {
        return base + "/" + tail;
    }

    std::string CleanupPath(StoreKind kind, CleanupTarget target) const
    {
        const auto &baseDir = baseDirs_[ToIndex(kind)];
        switch (target) {
            case CleanupTarget::KVDB:
                return JoinPath(baseDir, KVDB_DIR_NAME);
            case CleanupTarget::KEY_DIR:
                return JoinPath(baseDir, KEY_DIR_NAME);
            case CleanupTarget::ROOT:
            default:
                return baseDir;
        }
    }

    Options BuildOptions(StoreKind kind, const std::string &baseDir) const
    {
        Options options;
        options.createIfMissing = true;
        options.encrypt = false;
        options.autoSync = true;
        options.securityLevel = S1;
        options.kvStoreType = GetStoreType(kind);
        options.area = EL1;
        options.baseDir = baseDir;
        return options;
    }

    Options BuildNoCreateOptions(StoreKind kind) const
    {
        Options options = options_[ToIndex(kind)];
        options.createIfMissing = false;
        return options;
    }

    StorePtr &StoreRef(StoreKind kind)
    {
        return stores_[ToIndex(kind)];
    }

    std::vector<Entry> &EntryCache(StoreKind kind)
    {
        return cachedEntries_[ToIndex(kind)];
    }

    bool &TransactionFlag(StoreKind kind)
    {
        return inTransaction_[ToIndex(kind)];
    }

    bool EnsureStore(StoreKind kind)
    {
        auto &store = StoreRef(kind);
        if (store != nullptr) {
            return true;
        }
        (void)mkdir(baseDirs_[ToIndex(kind)].c_str(), DIRECTORY_MODE);
        (void)manager_.GetSingleKvStore(
            options_[ToIndex(kind)], appIds_[ToIndex(kind)], storeIds_[ToIndex(kind)], store);
        if (store == nullptr) {
            return false;
        }
        (void)store->GetStoreId();
        EnsureEntries(
            kind, provider_.ConsumeIntegralInRange<size_t>(1, MAX_SEED_ENTRIES));
        return true;
    }

    std::string MakeKey(StoreKind kind)
    {
        const auto index = ToIndex(kind);
        return BuildScopedName(KEY_PREFIX, kind, sequence_[index]++) + "_" + ConsumeToken(NAME_LIMIT, FALLBACK_TOKEN);
    }

    std::string MakeValue(StoreKind kind)
    {
        const auto index = ToIndex(kind);
        return BuildScopedName(VALUE_PREFIX, kind, sequence_[index]++) + "_" +
            ConsumeToken(VALUE_LIMIT, FALLBACK_TOKEN);
    }

    Entry MakeEntry(StoreKind kind)
    {
        Entry entry;
        entry.key = MakeKey(kind);
        entry.value = MakeValue(kind);
        return entry;
    }

    void TrackEntry(StoreKind kind, const Entry &entry)
    {
        auto &entries = EntryCache(kind);
        const auto key = entry.key.ToString();
        auto iter = std::find_if(entries.begin(), entries.end(), [&key](const Entry &item) {
            return item.key.ToString() == key;
        });
        if (iter != entries.end()) {
            iter->value = entry.value;
            return;
        }
        entries.push_back(entry);
        if (entries.size() > MAX_ENTRY_CACHE) {
            entries.erase(entries.begin());
        }
    }

    void EraseTrackedEntry(StoreKind kind, const std::string &key)
    {
        auto &entries = EntryCache(kind);
        entries.erase(std::remove_if(entries.begin(), entries.end(),
            [&key](const Entry &entry) {
                return entry.key.ToString() == key;
            }),
            entries.end());
    }

    void EnsureEntries(StoreKind kind, size_t desiredCount)
    {
        if (!EnsureStore(kind)) {
            return;
        }
        auto &store = StoreRef(kind);
        auto &entries = EntryCache(kind);
        if (entries.size() >= desiredCount) {
            return;
        }

        std::vector<Entry> newEntries;
        while (entries.size() + newEntries.size() < desiredCount) {
            newEntries.push_back(MakeEntry(kind));
        }

        if (newEntries.size() == 1) {
            (void)store->Put(newEntries.front().key, newEntries.front().value);
        } else if (!newEntries.empty()) {
            (void)store->PutBatch(newEntries);
        }

        for (const auto &entry : newEntries) {
            TrackEntry(kind, entry);
        }
    }

    Entry PickKnownOrNewEntry(StoreKind kind)
    {
        EnsureEntries(kind, 1);
        auto &entries = EntryCache(kind);
        if (!entries.empty() && provider_.ConsumeBool()) {
            return entries[provider_.ConsumeIntegralInRange<size_t>(0, entries.size() - 1)];
        }
        return MakeEntry(kind);
    }

    std::vector<std::string> MakeDeviceList(StoreKind kind)
    {
        std::vector<std::string> devices;
        const size_t deviceCount = provider_.ConsumeIntegralInRange<size_t>(0, MAX_DEVICE_COUNT);
        for (size_t index = 0; index < deviceCount; ++index) {
            devices.push_back(BuildScopedName(DEVICE_PREFIX, kind, sequence_[ToIndex(kind)]++) + "_" +
                ConsumeToken(NAME_LIMIT, FALLBACK_TOKEN));
        }
        return devices;
    }

    std::vector<std::string> MakeLabelList(StoreKind kind, const char *scope)
    {
        std::vector<std::string> labels;
        const size_t labelCount = provider_.ConsumeIntegralInRange<size_t>(1, MAX_DEVICE_COUNT);
        for (size_t index = 0; index < labelCount; ++index) {
            labels.push_back(BuildScopedName(scope, kind, index) + "_" + ConsumeToken(NAME_LIMIT, LABEL_PREFIX));
        }
        return labels;
    }

    std::string PickPrefix(StoreKind kind)
    {
        EnsureEntries(kind, 1);
        auto &entries = EntryCache(kind);
        if (entries.empty()) {
            return BuildScopedName(QUERY_PREFIX, kind, 0);
        }
        const auto &key = entries[provider_.ConsumeIntegralInRange<size_t>(0, entries.size() - 1)].key.ToString();
        if (key.empty()) {
            return BuildScopedName(QUERY_PREFIX, kind, 0);
        }
        const size_t prefixSize = provider_.ConsumeIntegralInRange<size_t>(1, key.size());
        return key.substr(0, prefixSize);
    }

    std::vector<std::string> PickKnownKeys(StoreKind kind)
    {
        EnsureEntries(kind, 1);
        std::vector<std::string> keys;
        auto &entries = EntryCache(kind);
        if (entries.empty()) {
            keys.push_back(MakeKey(kind));
            return keys;
        }
        const size_t count = provider_.ConsumeIntegralInRange<size_t>(1, std::min(entries.size(), MAX_BATCH_ENTRIES));
        for (size_t index = 0; index < count; ++index) {
            const auto &entry = entries[provider_.ConsumeIntegralInRange<size_t>(0, entries.size() - 1)];
            keys.push_back(entry.key.ToString());
        }
        return keys;
    }

    DataQuery BuildQuery(StoreKind kind)
    {
        DataQuery query;
        const auto queryKind = ConsumeEnum<QueryKind>(QueryKind::COUNT);
        const auto prefix = PickPrefix(kind);
        const auto field = BuildScopedName(FIELD_PREFIX, kind, sequence_[ToIndex(kind)]++);
        const int limit = static_cast<int>(provider_.ConsumeIntegralInRange<size_t>(1, MAX_BATCH_ENTRIES));
        const int offset = static_cast<int>(provider_.ConsumeIntegralInRange<size_t>(0, MAX_BATCH_ENTRIES));

        switch (queryKind) {
            case QueryKind::EMPTY:
                break;
            case QueryKind::PREFIX:
                query.KeyPrefix(prefix);
                break;
            case QueryKind::RESET_PREFIX:
                query.KeyPrefix(prefix).OrderByWriteTime(provider_.ConsumeBool()).Limit(limit, offset);
                query.Reset();
                query.KeyPrefix(prefix);
                break;
            case QueryKind::FILTERED:
                query.BeginGroup().KeyPrefix(prefix).EndGroup().OrderByWriteTime(provider_.ConsumeBool()).Limit(
                    limit, offset);
                break;
            case QueryKind::IN_KEYS:
                query.InKeys(PickKnownKeys(kind)).Limit(limit, offset);
                break;
            case QueryKind::DEVICE_SCOPED: {
                auto devices = MakeDeviceList(kind);
                query.KeyPrefix(prefix).Limit(limit, offset);
                if (!devices.empty()) {
                    query.DeviceId(devices.front());
                }
                break;
            }
            case QueryKind::COMPARE:
            default:
                query.GreaterThanOrEqualTo(field, prefix)
                    .LessThanOrEqualTo(field, prefix + ConsumeToken(NAME_LIMIT, FALLBACK_TOKEN))
                    .OrderByAsc(field)
                    .Limit(limit, offset);
                break;
        }
        (void)query.ToString();
        return query;
    }

    void CloseResultSet()
    {
        if (resultSet_ == nullptr) {
            return;
        }
        if (StoreRef(resultSetOwner_) != nullptr) {
            (void)StoreRef(resultSetOwner_)->CloseResultSet(resultSet_);
        }
        (void)resultSet_->Close();
        resultSet_.reset();
    }

    void ResetStoreState(StoreKind kind)
    {
        if (resultSet_ != nullptr && resultSetOwner_ == kind) {
            CloseResultSet();
        }
        StoreRef(kind).reset();
        EntryCache(kind).clear();
        TransactionFlag(kind) = false;
    }

    void FinalizeTransaction(StoreKind kind)
    {
        auto &store = StoreRef(kind);
        if (store == nullptr || !TransactionFlag(kind)) {
            return;
        }
        (void)store->Rollback();
        TransactionFlag(kind) = false;
    }

    void DispatchOperation(Operation operation)
    {
        const auto kind = ConsumeEnum<StoreKind>(StoreKind::COUNT);
        if (operation <= Operation::MANAGER_UNSUBSCRIBE_SWITCH_DATA) {
            DispatchManagerOperation(operation, kind);
            return;
        }
        if (operation <= Operation::STORE_CLOSE_RESULT_SET) {
            DispatchStoreDataOperation(operation, kind);
            return;
        }
        if (operation <= Operation::STORE_UNSUBSCRIBE_WITH_QUERY) {
            DispatchStoreQueryOperation(operation, kind);
            return;
        }
        DispatchStoreSyncOperation(operation, kind);
    }

    void DispatchManagerOperation(Operation operation, StoreKind kind)
    {
        switch (operation) {
            case Operation::MANAGER_GET_SINGLE_KV_STORE:
                ManagerGetSingleKvStore(kind);
                break;
            case Operation::MANAGER_GET_ALL_KV_STORE_ID:
                ManagerGetAllKvStoreId(kind);
                break;
            case Operation::MANAGER_CLOSE_KV_STORE:
                ManagerCloseKvStore(kind);
                break;
            case Operation::MANAGER_CLOSE_ALL_KV_STORE:
                ManagerCloseAllKvStore(kind);
                break;
            case Operation::MANAGER_DELETE_KV_STORE:
                ManagerDeleteKvStore(kind);
                break;
            case Operation::MANAGER_DELETE_ALL_KV_STORE:
                ManagerDeleteAllKvStore(kind);
                break;
            case Operation::MANAGER_REGISTER_DEATH_RECIPIENT:
                manager_.RegisterKvStoreServiceDeathRecipient(deathRecipient_);
                deathRecipient_->OnRemoteDied();
                break;
            case Operation::MANAGER_UN_REGISTER_DEATH_RECIPIENT:
                manager_.UnRegisterKvStoreServiceDeathRecipient(deathRecipient_);
                deathRecipient_->OnRemoteDied();
                break;
            case Operation::MANAGER_SET_EXECUTORS:
                ManagerSetExecutors();
                break;
            case Operation::MANAGER_PUT_SWITCH:
                ManagerPutSwitch(kind);
                break;
            case Operation::MANAGER_GET_SWITCH:
                ManagerGetSwitch(kind);
                break;
            case Operation::MANAGER_SUBSCRIBE_SWITCH_DATA:
                (void)manager_.SubscribeSwitchData(appIds_[ToIndex(kind)], observer_);
                break;
            case Operation::MANAGER_UNSUBSCRIBE_SWITCH_DATA:
                (void)manager_.UnsubscribeSwitchData(appIds_[ToIndex(kind)], observer_);
                break;
            case Operation::COUNT:
            default:
                break;
        }
    }

    void DispatchStoreDataOperation(Operation operation, StoreKind kind)
    {
        switch (operation) {
            case Operation::STORE_PUT:
                StorePut(kind);
                break;
            case Operation::STORE_GET:
                StoreGet(kind);
                break;
            case Operation::STORE_PUT_BATCH:
                StorePutBatch(kind);
                break;
            case Operation::STORE_DELETE:
                StoreDelete(kind);
                break;
            case Operation::STORE_DELETE_BATCH:
                StoreDeleteBatch(kind);
                break;
            case Operation::STORE_START_TRANSACTION:
                StoreStartTransaction(kind);
                break;
            case Operation::STORE_COMMIT:
                StoreCommit(kind);
                break;
            case Operation::STORE_ROLLBACK:
                StoreRollback(kind);
                break;
            case Operation::STORE_GET_ENTRIES_BY_PREFIX:
                StoreGetEntriesByPrefix(kind);
                break;
            case Operation::STORE_GET_ENTRIES_BY_QUERY:
                StoreGetEntriesByQuery(kind);
                break;
            case Operation::STORE_GET_RESULT_SET_BY_PREFIX:
                StoreGetResultSetByPrefix(kind);
                break;
            case Operation::STORE_GET_RESULT_SET_BY_QUERY:
                StoreGetResultSetByQuery(kind);
                break;
            case Operation::STORE_WALK_RESULT_SET:
                StoreWalkResultSet();
                break;
            case Operation::STORE_CLOSE_RESULT_SET:
                CloseResultSet();
                break;
            default:
                break;
        }
    }

    void DispatchStoreQueryOperation(Operation operation, StoreKind kind)
    {
        switch (operation) {
            case Operation::STORE_GET_COUNT:
                StoreGetCount(kind);
                break;
            case Operation::STORE_SUBSCRIBE_KV_STORE:
                StoreSubscribe(kind);
                break;
            case Operation::STORE_UN_SUBSCRIBE_KV_STORE:
                StoreUnSubscribe(kind);
                break;
            case Operation::STORE_BACKUP:
                StoreBackup(kind);
                break;
            case Operation::STORE_RESTORE:
                StoreRestore(kind);
                break;
            case Operation::STORE_DELETE_BACKUP:
                StoreDeleteBackup(kind);
                break;
            case Operation::STORE_GET_SECURITY_LEVEL:
                StoreGetSecurityLevel(kind);
                break;
            case Operation::STORE_SET_SYNC_PARAM:
                StoreSetSyncParam(kind);
                break;
            case Operation::STORE_GET_SYNC_PARAM:
                StoreGetSyncParam(kind);
                break;
            case Operation::STORE_SET_CAPABILITY_ENABLED:
                StoreSetCapabilityEnabled(kind);
                break;
            case Operation::STORE_SET_CAPABILITY_RANGE:
                StoreSetCapabilityRange(kind);
                break;
            case Operation::STORE_SUBSCRIBE_WITH_QUERY:
                StoreSubscribeWithQuery(kind);
                break;
            case Operation::STORE_UNSUBSCRIBE_WITH_QUERY:
                StoreUnsubscribeWithQuery(kind);
                break;
            default:
                break;
        }
    }

    void DispatchStoreSyncOperation(Operation operation, StoreKind kind)
    {
        switch (operation) {
            case Operation::STORE_SYNC_WITH_DELAY:
                StoreSyncWithDelay(kind);
                break;
            case Operation::STORE_SYNC_WITH_QUERY:
                StoreSyncWithQuery(kind);
                break;
            case Operation::STORE_SYNC_WITH_QUERY_RETRY:
                StoreSyncWithQueryRetry(kind);
                break;
            case Operation::STORE_REGISTER_SYNC_CALLBACK:
                StoreRegisterSyncCallback(kind);
                break;
            case Operation::STORE_UN_REGISTER_SYNC_CALLBACK:
                StoreUnRegisterSyncCallback(kind);
                break;
            case Operation::STORE_REMOVE_DEVICE_DATA:
                StoreRemoveDeviceData(kind);
                break;
            case Operation::STORE_GET_DEVICE_ENTRIES:
                StoreGetDeviceEntries(kind);
                break;
            case Operation::COUNT:
            default:
                break;
        }
    }

    void ManagerGetSingleKvStore(StoreKind kind)
    {
        std::shared_ptr<SingleKvStore> tempStore;
        StoreId tempStoreId = { BuildScopedName(STORE_PREFIX, kind, sequence_[ToIndex(kind)]++) };
        (void)manager_.GetSingleKvStore(options_[ToIndex(kind)], appIds_[ToIndex(kind)], tempStoreId, tempStore);
        (void)manager_.GetSingleKvStore(BuildNoCreateOptions(kind), appIds_[ToIndex(kind)], tempStoreId, tempStore);
        (void)manager_.CloseKvStore(appIds_[ToIndex(kind)], tempStoreId, baseDirs_[ToIndex(kind)]);
        (void)manager_.DeleteKvStore(appIds_[ToIndex(kind)], tempStoreId, baseDirs_[ToIndex(kind)]);
    }

    void ManagerGetAllKvStoreId(StoreKind kind)
    {
        std::vector<StoreId> storeIds;
        (void)manager_.GetAllKvStoreId(appIds_[ToIndex(kind)], storeIds);
        ManagerGetSingleKvStore(kind);
        (void)manager_.GetAllKvStoreId(appIds_[ToIndex(kind)], storeIds);
    }

    void ManagerCloseKvStore(StoreKind kind)
    {
        FinalizeTransaction(kind);
        (void)manager_.CloseKvStore(appIds_[ToIndex(kind)], storeIds_[ToIndex(kind)], baseDirs_[ToIndex(kind)]);
        ResetStoreState(kind);
    }

    void ManagerCloseAllKvStore(StoreKind kind)
    {
        FinalizeTransaction(kind);
        (void)manager_.CloseAllKvStore(appIds_[ToIndex(kind)]);
        ResetStoreState(kind);
    }

    void ManagerDeleteKvStore(StoreKind kind)
    {
        FinalizeTransaction(kind);
        (void)manager_.DeleteKvStore(appIds_[ToIndex(kind)], storeIds_[ToIndex(kind)], baseDirs_[ToIndex(kind)]);
        ResetStoreState(kind);
    }

    void ManagerDeleteAllKvStore(StoreKind kind)
    {
        FinalizeTransaction(kind);
        (void)manager_.DeleteAllKvStore(appIds_[ToIndex(kind)], baseDirs_[ToIndex(kind)]);
        ResetStoreState(kind);
    }

    void ManagerSetExecutors()
    {
        const size_t minThreads = provider_.ConsumeIntegralInRange<size_t>(MIN_EXECUTOR_COUNT, MAX_EXECUTOR_COUNT);
        const size_t maxThreads = provider_.ConsumeIntegralInRange<size_t>(minThreads, MAX_EXECUTOR_COUNT);
        executorPool_ = std::make_shared<ExecutorPool>(maxThreads, minThreads);
        manager_.SetExecutors(executorPool_);
    }

    void ManagerPutSwitch(StoreKind kind)
    {
        SwitchData switchData;
        switchData.value = provider_.ConsumeIntegral<uint32_t>();
        switchData.length = GetSwitchLength(ConsumeEnum<SwitchLengthKind>(SwitchLengthKind::COUNT));
        (void)manager_.PutSwitch(appIds_[ToIndex(kind)], switchData);
    }

    void ManagerGetSwitch(StoreKind kind)
    {
        auto devices = MakeDeviceList(kind);
        const std::string networkId = devices.empty() ? BuildScopedName(DEVICE_PREFIX, kind, 0) : devices.front();
        (void)manager_.GetSwitch(appIds_[ToIndex(kind)], networkId);
    }

    void StorePut(StoreKind kind)
    {
        if (!EnsureStore(kind)) {
            return;
        }
        const auto entry = MakeEntry(kind);
        (void)StoreRef(kind)->Put(entry.key, entry.value);
        TrackEntry(kind, entry);
    }

    void StoreGet(StoreKind kind)
    {
        if (!EnsureStore(kind)) {
            return;
        }
        const auto entry = PickKnownOrNewEntry(kind);
        Value value;
        (void)StoreRef(kind)->Get(entry.key, value);
    }

    void StorePutBatch(StoreKind kind)
    {
        if (!EnsureStore(kind)) {
            return;
        }
        std::vector<Entry> entries;
        const size_t count = provider_.ConsumeIntegralInRange<size_t>(1, MAX_BATCH_ENTRIES);
        for (size_t index = 0; index < count; ++index) {
            entries.push_back(MakeEntry(kind));
        }
        (void)StoreRef(kind)->PutBatch(entries);
        for (const auto &entry : entries) {
            TrackEntry(kind, entry);
        }
    }

    void StoreDelete(StoreKind kind)
    {
        if (!EnsureStore(kind)) {
            return;
        }
        const auto entry = PickKnownOrNewEntry(kind);
        (void)StoreRef(kind)->Delete(entry.key);
        EraseTrackedEntry(kind, entry.key.ToString());
    }

    void StoreDeleteBatch(StoreKind kind)
    {
        if (!EnsureStore(kind)) {
            return;
        }
        std::vector<Key> keys;
        for (const auto &key : PickKnownKeys(kind)) {
            keys.emplace_back(key);
            EraseTrackedEntry(kind, key);
        }
        (void)StoreRef(kind)->DeleteBatch(keys);
    }

    void StoreStartTransaction(StoreKind kind)
    {
        if (!EnsureStore(kind)) {
            return;
        }
        const auto status = StoreRef(kind)->StartTransaction();
        if (status == Status::SUCCESS) {
            TransactionFlag(kind) = true;
        }
    }

    void StoreCommit(StoreKind kind)
    {
        if (!EnsureStore(kind)) {
            return;
        }
        const auto status = StoreRef(kind)->Commit();
        if (status == Status::SUCCESS) {
            TransactionFlag(kind) = false;
        }
    }

    void StoreRollback(StoreKind kind)
    {
        if (!EnsureStore(kind)) {
            return;
        }
        const auto status = StoreRef(kind)->Rollback();
        if (status == Status::SUCCESS) {
            TransactionFlag(kind) = false;
        }
    }

    void StoreGetEntriesByPrefix(StoreKind kind)
    {
        if (!EnsureStore(kind)) {
            return;
        }
        EnsureEntries(kind, 1);
        std::vector<Entry> entries;
        (void)StoreRef(kind)->GetEntries(PickPrefix(kind), entries);
    }

    void StoreGetEntriesByQuery(StoreKind kind)
    {
        if (!EnsureStore(kind)) {
            return;
        }
        EnsureEntries(kind, 1);
        std::vector<Entry> entries;
        (void)StoreRef(kind)->GetEntries(BuildQuery(kind), entries);
    }

    void StoreGetResultSetByPrefix(StoreKind kind)
    {
        if (!EnsureStore(kind)) {
            return;
        }
        EnsureEntries(kind, 1);
        CloseResultSet();
        (void)StoreRef(kind)->GetResultSet(PickPrefix(kind), resultSet_);
        resultSetOwner_ = kind;
    }

    void StoreGetResultSetByQuery(StoreKind kind)
    {
        if (!EnsureStore(kind)) {
            return;
        }
        EnsureEntries(kind, 1);
        CloseResultSet();
        (void)StoreRef(kind)->GetResultSet(BuildQuery(kind), resultSet_);
        resultSetOwner_ = kind;
    }

    void StoreWalkResultSet()
    {
        if (resultSet_ == nullptr) {
            return;
        }

        const size_t stepCount = provider_.ConsumeIntegralInRange<size_t>(1, MAX_RESULT_SET_STEPS);
        for (size_t index = 0; index < stepCount; ++index) {
            Entry entry;
            (void)resultSet_->GetCount();
            (void)resultSet_->GetPosition();
            (void)resultSet_->IsBeforeFirst();
            (void)resultSet_->IsFirst();
            (void)resultSet_->IsLast();
            (void)resultSet_->IsAfterLast();
            switch (ConsumeEnum<ResultSetMove>(ResultSetMove::COUNT)) {
                case ResultSetMove::FIRST:
                    (void)resultSet_->MoveToFirst();
                    break;
                case ResultSetMove::LAST:
                    (void)resultSet_->MoveToLast();
                    break;
                case ResultSetMove::NEXT:
                    (void)resultSet_->MoveToNext();
                    break;
                case ResultSetMove::PREVIOUS:
                    (void)resultSet_->MoveToPrevious();
                    break;
                case ResultSetMove::RELATIVE:
                    (void)resultSet_->Move(provider_.ConsumeIntegralInRange<int>(RELATIVE_MOVE_MIN,
                        RELATIVE_MOVE_BOUND));
                    break;
                case ResultSetMove::ABSOLUTE:
                default:
                    (void)resultSet_->MoveToPosition(provider_.ConsumeIntegralInRange<int>(RESULT_SET_POSITION_MIN,
                        RESULT_SET_POSITION_MAX));
                    break;
            }
            (void)resultSet_->GetEntry(entry);
            (void)resultSet_->IsSchemaStore();
        }
    }

    void StoreGetCount(StoreKind kind)
    {
        if (!EnsureStore(kind)) {
            return;
        }
        int count = 0;
        (void)StoreRef(kind)->GetCount(BuildQuery(kind), count);
    }

    void StoreSubscribe(StoreKind kind)
    {
        if (!EnsureStore(kind)) {
            return;
        }
        const auto subscribeType = GetSubscribeType(ConsumeEnum<SubscribeKind>(SubscribeKind::COUNT));
        (void)StoreRef(kind)->SubscribeKvStore(subscribeType, observer_);
    }

    void StoreUnSubscribe(StoreKind kind)
    {
        if (!EnsureStore(kind)) {
            return;
        }
        const auto subscribeType = GetSubscribeType(ConsumeEnum<SubscribeKind>(SubscribeKind::COUNT));
        (void)StoreRef(kind)->UnSubscribeKvStore(subscribeType, observer_);
    }

    void StoreBackup(StoreKind kind)
    {
        if (!EnsureStore(kind)) {
            return;
        }
        (void)StoreRef(kind)->Backup(backupFiles_[ToIndex(kind)], baseDirs_[ToIndex(kind)]);
    }

    void StoreRestore(StoreKind kind)
    {
        if (!EnsureStore(kind)) {
            return;
        }
        (void)StoreRef(kind)->Restore(backupFiles_[ToIndex(kind)], baseDirs_[ToIndex(kind)]);
    }

    void StoreDeleteBackup(StoreKind kind)
    {
        if (!EnsureStore(kind)) {
            return;
        }
        std::map<std::string, Status> deleteStatus;
        std::vector<std::string> files = {
            backupFiles_[ToIndex(kind)],
            backupFiles_[ToIndex(kind)] + "_" + ConsumeToken(NAME_LIMIT, FALLBACK_TOKEN),
        };
        (void)StoreRef(kind)->DeleteBackup(files, baseDirs_[ToIndex(kind)], deleteStatus);
    }

    void StoreGetSecurityLevel(StoreKind kind)
    {
        if (!EnsureStore(kind)) {
            return;
        }
        SecurityLevel level = SecurityLevel::INVALID_LABEL;
        (void)StoreRef(kind)->GetSecurityLevel(level);
    }

    void StoreSetSyncParam(StoreKind kind)
    {
        if (!EnsureStore(kind)) {
            return;
        }
        KvSyncParam syncParam { provider_.ConsumeIntegralInRange<uint32_t>(0, MAX_SYNC_DELAY_MS) };
        (void)StoreRef(kind)->SetSyncParam(syncParam);
    }

    void StoreGetSyncParam(StoreKind kind)
    {
        if (!EnsureStore(kind)) {
            return;
        }
        KvSyncParam syncParam {};
        (void)StoreRef(kind)->GetSyncParam(syncParam);
    }

    void StoreSetCapabilityEnabled(StoreKind kind)
    {
        if (!EnsureStore(kind)) {
            return;
        }
        (void)StoreRef(kind)->SetCapabilityEnabled(provider_.ConsumeBool());
    }

    void StoreSetCapabilityRange(StoreKind kind)
    {
        if (!EnsureStore(kind)) {
            return;
        }
        (void)StoreRef(kind)->SetCapabilityRange(
            MakeLabelList(kind, LABEL_PREFIX), MakeLabelList(kind, DEVICE_PREFIX));
    }

    void StoreSubscribeWithQuery(StoreKind kind)
    {
        if (!EnsureStore(kind)) {
            return;
        }
        (void)StoreRef(kind)->SubscribeWithQuery(MakeDeviceList(kind), BuildQuery(kind));
    }

    void StoreUnsubscribeWithQuery(StoreKind kind)
    {
        if (!EnsureStore(kind)) {
            return;
        }
        (void)StoreRef(kind)->UnsubscribeWithQuery(MakeDeviceList(kind), BuildQuery(kind));
    }

    void StoreSyncWithDelay(StoreKind kind)
    {
        if (!EnsureStore(kind)) {
            return;
        }
        const auto mode = GetSyncMode(ConsumeEnum<SyncModeKind>(SyncModeKind::COUNT));
        (void)StoreRef(kind)->Sync(MakeDeviceList(kind), mode,
            provider_.ConsumeIntegralInRange<uint32_t>(0, MAX_SYNC_DELAY_MS));
    }

    void StoreSyncWithQuery(StoreKind kind)
    {
        if (!EnsureStore(kind)) {
            return;
        }
        const auto mode = GetSyncMode(ConsumeEnum<SyncModeKind>(SyncModeKind::COUNT));
        (void)StoreRef(kind)->Sync(MakeDeviceList(kind), mode, BuildQuery(kind), syncCallback_);
    }

    void StoreSyncWithQueryRetry(StoreKind kind)
    {
        if (!EnsureStore(kind)) {
            return;
        }
        const auto mode = GetSyncMode(ConsumeEnum<SyncModeKind>(SyncModeKind::COUNT));
        (void)StoreRef(kind)->Sync(MakeDeviceList(kind), mode, BuildQuery(kind), provider_.ConsumeBool(),
            syncCallback_);
    }

    void StoreRegisterSyncCallback(StoreKind kind)
    {
        if (!EnsureStore(kind)) {
            return;
        }
        (void)StoreRef(kind)->RegisterSyncCallback(syncCallback_);
    }

    void StoreUnRegisterSyncCallback(StoreKind kind)
    {
        if (!EnsureStore(kind)) {
            return;
        }
        (void)StoreRef(kind)->UnRegisterSyncCallback();
    }

    void StoreRemoveDeviceData(StoreKind kind)
    {
        if (!EnsureStore(kind)) {
            return;
        }
        auto devices = MakeDeviceList(kind);
        const std::string deviceId = devices.empty() ? std::string() : devices.front();
        (void)StoreRef(kind)->RemoveDeviceData(deviceId);
    }

    void StoreGetDeviceEntries(StoreKind kind)
    {
        if (!EnsureStore(kind)) {
            return;
        }
        std::vector<Entry> entries;
        auto devices = MakeDeviceList(kind);
        const std::string deviceId = devices.empty() ? BuildScopedName(DEVICE_PREFIX, kind, 0) : devices.front();
        (void)StoreRef(kind)->GetDeviceEntries(deviceId, entries);
    }

    void TearDown()
    {
        if (isTornDown_) {
            return;
        }
        isTornDown_ = true;

        CloseResultSet();
        manager_.UnRegisterKvStoreServiceDeathRecipient(deathRecipient_);

        for (size_t index = 0; index < STORE_KIND_COUNT; ++index) {
            const auto kind = static_cast<StoreKind>(index);
            FinalizeTransaction(kind);
            if (stores_[index] != nullptr) {
                (void)stores_[index]->UnRegisterSyncCallback();
                (void)stores_[index]->UnSubscribeKvStore(SubscribeType::SUBSCRIBE_TYPE_ALL, observer_);
            }
            (void)manager_.UnsubscribeSwitchData(appIds_[index], observer_);
            (void)manager_.CloseKvStore(appIds_[index], storeIds_[index], baseDirs_[index]);
            stores_[index].reset();
            (void)manager_.DeleteKvStore(appIds_[index], storeIds_[index], baseDirs_[index]);
            (void)manager_.DeleteAllKvStore(appIds_[index], baseDirs_[index]);
            (void)std::remove(JoinPath(baseDirs_[index], backupFiles_[index].c_str()).c_str());
            (void)std::remove(CleanupPath(kind, CleanupTarget::KEY_DIR).c_str());
            (void)std::remove(CleanupPath(kind, CleanupTarget::KVDB).c_str());
            (void)std::remove(CleanupPath(kind, CleanupTarget::ROOT).c_str());
        }
    }

    FuzzedDataProvider &provider_;
    DistributedKvDataManager manager_;
    std::array<StorePtr, STORE_KIND_COUNT> stores_ {};
    std::array<std::vector<Entry>, STORE_KIND_COUNT> cachedEntries_ {};
    std::array<Options, STORE_KIND_COUNT> options_ {};
    std::array<AppId, STORE_KIND_COUNT> appIds_ {};
    std::array<StoreId, STORE_KIND_COUNT> storeIds_ {};
    std::array<std::string, STORE_KIND_COUNT> baseDirs_ {};
    std::array<std::string, STORE_KIND_COUNT> backupFiles_ {};
    std::array<size_t, STORE_KIND_COUNT> sequence_ {};
    std::array<bool, STORE_KIND_COUNT> inTransaction_ {};
    std::shared_ptr<KvStoreResultSet> resultSet_ = nullptr;
    std::shared_ptr<TestObserver> observer_ = nullptr;
    std::shared_ptr<TestSyncCallback> syncCallback_ = nullptr;
    std::shared_ptr<TestDeathRecipient> deathRecipient_ = nullptr;
    std::shared_ptr<ExecutorPool> executorPool_ = nullptr;
    std::string seed_;
    StoreKind resultSetOwner_;
    bool isTornDown_ = false;
};
} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (data == nullptr || size == 0) {
        return 0;
    }
    FuzzedDataProvider provider(data, size);
    KvStoreFuzzContext context(provider);
    context.Run();
    return 0;
}
} // namespace OHOS
