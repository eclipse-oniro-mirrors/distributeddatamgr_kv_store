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
#define LOG_TAG "KV_FAULT_INJECT"

#include "kv_fault_injector.h"

#include <cstdint>
#include <fstream>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <random>
#include <string>
#include <unordered_map>

#include <nlohmann/json.hpp>

#include "log_print.h"
#include "store_util.h"

namespace OHOS::DistributedKv {
namespace {
using json = nlohmann::json;

constexpr int32_t PROBABILITY_MAX_PERCENT = 100;
constexpr uint64_t HIT_LOG_INTERVAL = 100;
constexpr const char *FAULT_CONFIG_NAME = "/kvdb_fault_inject_config.json";
constexpr std::streamsize MAX_CONFIG_SIZE = 1024 * 1024;
constexpr size_t COMMENT_DELIM_LEN = 2;

std::atomic<uint64_t> g_hitLogSeq = { 0 };

void LogHit(const std::string &storeId, const std::string &what)
{
    uint64_t seq = g_hitLogSeq.fetch_add(1, std::memory_order_relaxed);
    if (seq % HIT_LOG_INTERVAL != 0) {
        return;
    }
    ZLOGW("fault inject hit store[%{public}s] what[%{public}s] seq[%{public}lld]",
        StoreUtil::Anonymous(storeId).c_str(), what.c_str(), static_cast<long long>(seq));
}

int OpKeyToEnum(const std::string &key)
{
    if (key == "put") {
        return static_cast<int>(KvFaultOp::PUT);
    }
    if (key == "delete") {
        return static_cast<int>(KvFaultOp::DELETE);
    }
    if (key == "get") {
        return static_cast<int>(KvFaultOp::GET);
    }
    if (key == "getEntries") {
        return static_cast<int>(KvFaultOp::GET_ENTRIES);
    }
    if (key == "getResultSet") {
        return static_cast<int>(KvFaultOp::GET_RESULT_SET);
    }
    if (key == "transaction") {
        return static_cast<int>(KvFaultOp::TRANSACTION);
    }
    if (key == "resultSetRead") {
        return static_cast<int>(KvFaultOp::RESULT_SET_READ);
    }
    return -1;
}

void WarnCleanupLike(const std::string &name)
{
    static const char *cleanupMethods[] = { "Commit", "Rollback", "Close", "CloseResultSet", "Release" };
    for (auto *cleanupName : cleanupMethods) {
        if (name == cleanupName) {
            ZLOGW("cleanup-like method [%{public}s] injected; convergence depends on caller rollback/destruction",
                name.c_str());
            return;
        }
    }
}

bool ParseParams(const json &node, int64_t &count, int32_t &probability)
{
    count = -1;
    probability = PROBABILITY_MAX_PERCENT;
    if (!node.is_object()) {
        return false;
    }
    if (node.contains("count")) {
        const auto &c = node.at("count");
        if (!c.is_number_integer()) {
            return false;
        }
        if (c.is_number_unsigned() && c.get<uint64_t>() > static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
            return false;
        }
        count = c.get<int64_t>();
        if (count < -1) {
            return false;
        }
    }
    if (node.contains("probability")) {
        const auto &p = node.at("probability");
        if (!p.is_number_integer()) {
            return false;
        }
        if (p.is_number_unsigned() && p.get<uint64_t>() > static_cast<uint64_t>(PROBABILITY_MAX_PERCENT)) {
            return false;
        }
        int64_t value = p.get<int64_t>();
        if (value < 0) {
            return false;
        }
        probability = static_cast<int32_t>(value);
    }
    return true;
}

void StripComments(const std::string &in, std::string &out)
{
    out.reserve(in.size());
    bool inString = false;
    bool escaped = false;
    size_t i = 0;
    while (i < in.size()) {
        char c = in[i];
        if (inString) {
            out.push_back(c);
            if (escaped) {
                escaped = false;
            } else if (c == '\\') {
                escaped = true;
            } else if (c == '"') {
                inString = false;
            }
            i++;
            continue;
        }
        if (c == '"') {
            inString = true;
            out.push_back(c);
            i++;
            continue;
        }
        if ((c == '#') || (c == '/' && in[i + 1] == '/')) {
            while (in[i] != '\n') {
                i++;
            }
            out.push_back('\n');
            i++;
            continue;
        }
        if (c == '/' && in[i + 1] == '*') {
            i += COMMENT_DELIM_LEN;
            while (i + 1 < in.size() && !(in[i] == '*' && in[i + 1] == '/')) {
                i++;
            }
            i += COMMENT_DELIM_LEN;
            continue;
        }
        out.push_back(c);
        i++;
    }
}

struct ParsedEntry {
    int64_t count = -1;
    int32_t probability = PROBABILITY_MAX_PERCENT;
};

void CountUnknownTopLevelFields(const json &root)
{
    int32_t unknownFields = 0;
    for (auto it = root.begin(); it != root.end(); ++it) {
        if (it.key() != "stores") {
            unknownFields++;
        }
    }
    if (unknownFields > 0) {
        ZLOGW("kvdb_fault_inject_config.json has %{public}d unknown top-level fields, ignored", unknownFields);
    }
}

const json *FindStoreNode(const json &root, const std::string &storeId)
{
    if (root.is_discarded() || !root.is_object()) {
        ZLOGW("invalid kvdb_fault_inject_config.json, treated as no config");
        return nullptr;
    }
    CountUnknownTopLevelFields(root);
    if (!root.contains("stores") || !root.at("stores").is_object()) {
        return nullptr;
    }
    const auto &stores = root.at("stores");
    if (!stores.contains(storeId) || !stores.at(storeId).is_object()) {
        return nullptr;
    }
    return &stores.at(storeId);
}

std::map<std::string, ParsedEntry> ParseParamMap(const json &store, const char *keyName, bool warnCleanup)
{
    std::map<std::string, ParsedEntry> result;
    if (!store.contains(keyName) || !store.at(keyName).is_object()) {
        return result;
    }
    const auto &node = store.at(keyName);
    for (auto it = node.begin(); it != node.end(); ++it) {
        if (warnCleanup) {
            WarnCleanupLike(it.key());
        }
        ParsedEntry params;
        if (!ParseParams(it.value(), params.count, params.probability)) {
            ZLOGW("invalid %{public}s entry [%{public}s], ignored", keyName, it.key().c_str());
            continue;
        }
        result[it.key()] = params;
    }
    return result;
}

bool ReadConfigFile(const std::string &path, std::string &content)
{
    std::ifstream fin(path, std::ios::in | std::ios::ate);
    if (!fin.is_open()) {
        return false;
    }
    if (fin.tellg() > MAX_CONFIG_SIZE) {
        ZLOGW("kvdb_fault_inject_config.json too large, treated as no config");
        return false;
    }
    fin.seekg(0, std::ios::beg);
    std::string line;
    while (std::getline(fin, line)) {
        content += line;
        content += '\n';
    }
    fin.close();
    return true;
}
}

std::shared_ptr<KvFaultInjector::StoreEntry> KvFaultInjector::LoadEntry() const
{
    auto entry = std::make_shared<StoreEntry>();
    std::string content;
    if (!ReadConfigFile(dbDir_ + FAULT_CONFIG_NAME, content)) {
        return entry;
    }
    std::string stripped;
    StripComments(content, stripped);
    json config = json::parse(stripped, nullptr, false);
    const json *store = FindStoreNode(config, storeId_);
    if (store == nullptr) {
        return entry;
    }
    if (store->contains("open")) {
        ParsedEntry params;
        if (ParseParams(store->at("open"), params.count, params.probability)) {
            ApplyOpen(params.count, params.probability, *entry);
        } else {
            ZLOGW("invalid open entry for store, ignored");
        }
    }
    for (const auto &item : ParseParamMap(*store, "operations", false)) {
        ApplyOperation(item.first, item.second.count, item.second.probability, *entry);
    }
    for (const auto &item : ParseParamMap(*store, "methods", true)) {
        ApplyMethod(item.first, item.second.count, item.second.probability, *entry);
    }
    return entry;
}

KvFaultInjector::KvFaultInjector(const std::string &dbDir, const std::string &storeId)
    : dbDir_(dbDir), storeId_(storeId)
{
    entry_ = LoadEntry();
    enabled_ = entry_ != nullptr && !entry_->IsEmpty();
}

bool KvFaultInjector::Hit(const std::string &methodName, KvFaultOp op)
{
    return CheckMethod(methodName) || Check(op);
}

bool KvFaultInjector::TryConsume(InjectConfig &cfg)
{
    std::lock_guard<std::mutex> lock(cfg.mutex);
    if (cfg.count == 0) {
        return false;
    }
    if (cfg.count > 0 && cfg.remaining.load() <= 0) {
        return false;
    }
    if (cfg.probability <= 0) {
        return false;
    }
    std::uniform_int_distribution<int> dist(0, PROBABILITY_MAX_PERCENT - 1);
    if (dist(cfg.rng) >= cfg.probability) {
        return false;
    }
    if (cfg.count > 0) {
        cfg.remaining.fetch_sub(1);
    }
    return true;
}

void KvFaultInjector::ApplyOpen(int64_t count, int32_t probability, StoreEntry &entry) const
{
    auto cfg = std::make_shared<InjectConfig>();
    cfg->count = count;
    cfg->probability = probability;
    cfg->remaining.store(count);
    entry.openConfig = cfg;
}

void KvFaultInjector::ApplyOperation(
    const std::string &key, int64_t count, int32_t probability, StoreEntry &entry) const
{
    int op = OpKeyToEnum(key);
    if (op < 0) {
        ZLOGW("unknown operation key [%{public}s], ignored", key.c_str());
        return;
    }
    auto cfg = std::make_shared<InjectConfig>();
    cfg->count = count;
    cfg->probability = probability;
    cfg->remaining.store(count);
    entry.opConfigs[op] = cfg;
}

void KvFaultInjector::ApplyMethod(
    const std::string &name, int64_t count, int32_t probability, StoreEntry &entry) const
{
    auto cfg = std::make_shared<InjectConfig>();
    cfg->count = count;
    cfg->probability = probability;
    cfg->remaining.store(count);
    entry.methodConfigs[name] = cfg;
}

bool KvFaultInjector::Check(KvFaultOp op)
{
    if (!enabled_) {
        return false;
    }
    auto cfgIt = entry_->opConfigs.find(static_cast<int>(op));
    if (cfgIt == entry_->opConfigs.end()) {
        return false;
    }
    if (TryConsume(*cfgIt->second)) {
        LogHit(storeId_, "op:" + std::to_string(static_cast<int>(op)));
        return true;
    }
    return false;
}

bool KvFaultInjector::CheckMethod(const std::string &methodName)
{
    if (!enabled_) {
        return false;
    }
    auto cfgIt = entry_->methodConfigs.find(methodName);
    if (cfgIt == entry_->methodConfigs.end()) {
        return false;
    }
    if (TryConsume(*cfgIt->second)) {
        LogHit(storeId_, "method:" + methodName);
        return true;
    }
    return false;
}

bool KvFaultInjector::ConsumeOpen()
{
    if (!enabled_ || entry_->openConfig == nullptr) {
        return false;
    }
    if (TryConsume(*entry_->openConfig)) {
        LogHit(storeId_, "open");
        return true;
    }
    return false;
}

bool KvFaultInjector::HasEntry() const
{
    return enabled_ && !entry_->IsEmpty();
}

}
