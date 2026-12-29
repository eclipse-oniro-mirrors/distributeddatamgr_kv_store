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

#ifndef OHOS_DISTRIBUTED_DATA_FRAMEWORKS_KVDB_KV_FAULT_INJECTOR_H
#define OHOS_DISTRIBUTED_DATA_FRAMEWORKS_KVDB_KV_FAULT_INJECTOR_H

#include <atomic>
#include <memory>
#include <mutex>
#include <random>
#include <string>
#include <unordered_map>

namespace OHOS::DistributedKv {

enum class KvFaultOp {
    PUT,
    DELETE,
    GET,
    GET_ENTRIES,
    GET_RESULT_SET,
    TRANSACTION,
    RESULT_SET_READ,
};

class KvFaultInjector {
public:
    explicit KvFaultInjector(const std::string &dbDir, const std::string &storeId);
    ~KvFaultInjector() = default;

    bool Hit(const std::string &methodName, KvFaultOp op);

    bool Check(KvFaultOp op);

    bool CheckMethod(const std::string &methodName);

    bool ConsumeOpen();

    bool HasEntry() const;

private:
    KvFaultInjector(const KvFaultInjector &) = delete;
    KvFaultInjector &operator=(const KvFaultInjector &) = delete;

    struct InjectConfig {
        int64_t count = -1;
        int probability = 100;
        std::atomic<int64_t> remaining{ 0 };
        std::mutex mutex;
        std::mt19937 rng{ std::random_device{}() };
    };

    struct StoreEntry {
        std::shared_ptr<InjectConfig> openConfig;
        std::unordered_map<int, std::shared_ptr<InjectConfig>> opConfigs;
        std::unordered_map<std::string, std::shared_ptr<InjectConfig>> methodConfigs;

        bool IsEmpty() const
        {
            return openConfig == nullptr && opConfigs.empty() && methodConfigs.empty();
        }
    };

    void ApplyOpen(int64_t count, int32_t probability, StoreEntry &entry) const;
    void ApplyOperation(const std::string &key, int64_t count, int32_t probability, StoreEntry &entry) const;
    void ApplyMethod(const std::string &name, int64_t count, int32_t probability, StoreEntry &entry) const;

    static bool TryConsume(InjectConfig &cfg);
    std::shared_ptr<StoreEntry> LoadEntry() const;

    std::string dbDir_;
    std::string storeId_;
    std::shared_ptr<StoreEntry> entry_;
    bool enabled_ = false;
};

#ifdef KV_FAULT_INJECTION_ENABLE
#define KV_FAULT_INJECT_HIT(inj, op, name, ret) \
    if ((inj) != nullptr && (inj)->Hit(name, KvFaultOp::op)) { \
        return ret; \
    }
#define KV_FAULT_INJECT_METHOD(inj, name, ret) \
    if ((inj) != nullptr && (inj)->CheckMethod(name)) { \
        return ret; \
    }
#define KV_FAULT_INJECT_WRAP(resultSet, inj) \
    if ((resultSet) != nullptr && (inj) != nullptr && (inj)->HasEntry()) { \
        (resultSet) = std::make_shared<KvStoreResultSetDecorator>((resultSet), (inj)); \
    }
#else
#define KV_FAULT_INJECT_HIT(inj, op, name, ret)
#define KV_FAULT_INJECT_METHOD(inj, name, ret)
#define KV_FAULT_INJECT_WRAP(resultSet, inj)
#endif

}

#endif
