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

#include "schema_fuzzer_util.h"

#include <sys/stat.h>

#include "store_errno.h"

namespace OHOS {
namespace DistributedKv {
namespace {
constexpr size_t ENTRY_COUNT = 5;
constexpr size_t MIN_PREDICATE_COUNT = 1;
constexpr size_t MAX_PREDICATE_COUNT = 8;
constexpr size_t MIN_LIST_SIZE = 1;
constexpr size_t MAX_LIST_SIZE = 4;
constexpr double SCORE_SCALE = 0.5;
constexpr mode_t DIR_MODE = S_IRWXU | S_IRWXG | S_IROTH | S_IXOTH;
const std::string BASE_DIR_PREFIX = "/data/service/el1/public/database/";
const std::string SCHEMA_DEFINE = "{\"SCHEMA_VERSION\":\"1.0\","
    "\"SCHEMA_MODE\":\"COMPATIBLE\","
    "\"SCHEMA_SKIPSIZE\":0,"
    "\"SCHEMA_DEFINE\":{"
        "\"name\":\"STRING\","
        "\"age\":\"INTEGER\","
        "\"score\":\"DOUBLE\","
        "\"flag\":\"BOOL\""
    "},"
    "\"SCHEMA_INDEXES\":[\"$.age\",\"$.name\"]}";
const std::vector<std::string> SCHEMA_FIELDS = { "$.name", "$.age", "$.score", "$.flag" };

enum PredicateType : uint8_t {
    PRED_EQUAL_TO = 0,
    PRED_NOT_EQUAL_TO,
    PRED_GREATER_THAN,
    PRED_LESS_THAN,
    PRED_GREATER_THAN_OR_EQUAL_TO,
    PRED_LESS_THAN_OR_EQUAL_TO,
    PRED_IS_NULL,
    PRED_IS_NOT_NULL,
    PRED_IN,
    PRED_NOT_IN,
    PRED_LIKE,
    PRED_UNLIKE,
    PRED_AND,
    PRED_OR,
    PRED_BEGIN_GROUP,
    PRED_END_GROUP,
    PRED_ORDER_BY_ASC,
    PRED_ORDER_BY_DESC,
    PRED_ORDER_BY_WRITE_TIME,
    PRED_LIMIT,
    PRED_KEY_PREFIX,
    PRED_DEVICE_ID,
    PRED_SUGGEST_INDEX,
    PRED_IN_KEYS,
    PRED_BUTT
};

enum ValueType : uint8_t {
    VALUE_INT = 0,
    VALUE_INT64,
    VALUE_DOUBLE,
    VALUE_STRING,
    VALUE_BOOL
};

std::string PickField(FuzzedDataProvider &provider)
{
    if (provider.ConsumeBool()) {
        return SCHEMA_FIELDS[provider.ConsumeIntegralInRange<size_t>(0, SCHEMA_FIELDS.size() - 1)];
    }
    return provider.ConsumeRandomLengthString();
}

template<typename T, typename Generator>
std::vector<T> ConsumeList(FuzzedDataProvider &provider, Generator generator)
{
    size_t size = provider.ConsumeIntegralInRange<size_t>(MIN_LIST_SIZE, MAX_LIST_SIZE);
    std::vector<T> list;
    for (size_t i = 0; i < size; i++) {
        list.push_back(generator());
    }
    return list;
}

template<typename T>
void ApplyEqual(DataQuery &query, bool isNot, const std::string &field, const T &value)
{
    if (isNot) {
        query.NotEqualTo(field, value);
    } else {
        query.EqualTo(field, value);
    }
}

void AppendEqual(FuzzedDataProvider &provider, DataQuery &query, const std::string &field, bool isNot)
{
    uint8_t type = provider.ConsumeIntegralInRange<uint8_t>(VALUE_INT, VALUE_BOOL);
    if (type == VALUE_INT) {
        ApplyEqual(query, isNot, field, provider.ConsumeIntegral<int>());
    } else if (type == VALUE_INT64) {
        ApplyEqual(query, isNot, field, provider.ConsumeIntegral<int64_t>());
    } else if (type == VALUE_DOUBLE) {
        ApplyEqual(query, isNot, field, provider.ConsumeFloatingPoint<double>());
    } else if (type == VALUE_STRING) {
        ApplyEqual(query, isNot, field, provider.ConsumeRandomLengthString());
    } else {
        ApplyEqual(query, isNot, field, provider.ConsumeBool());
    }
}

template<typename T>
void ApplyCompare(DataQuery &query, uint8_t op, const std::string &field, const T &value)
{
    if (op == PRED_GREATER_THAN) {
        query.GreaterThan(field, value);
    } else if (op == PRED_LESS_THAN) {
        query.LessThan(field, value);
    } else if (op == PRED_GREATER_THAN_OR_EQUAL_TO) {
        query.GreaterThanOrEqualTo(field, value);
    } else {
        query.LessThanOrEqualTo(field, value);
    }
}

void AppendCompare(FuzzedDataProvider &provider, DataQuery &query, const std::string &field, uint8_t op)
{
    uint8_t type = provider.ConsumeIntegralInRange<uint8_t>(VALUE_INT, VALUE_STRING);
    if (type == VALUE_INT) {
        ApplyCompare(query, op, field, provider.ConsumeIntegral<int>());
    } else if (type == VALUE_INT64) {
        ApplyCompare(query, op, field, provider.ConsumeIntegral<int64_t>());
    } else if (type == VALUE_DOUBLE) {
        ApplyCompare(query, op, field, provider.ConsumeFloatingPoint<double>());
    } else {
        ApplyCompare(query, op, field, provider.ConsumeRandomLengthString());
    }
}

template<typename T>
void ApplyIn(DataQuery &query, bool isNot, const std::string &field, const std::vector<T> &list)
{
    if (isNot) {
        query.NotIn(field, list);
    } else {
        query.In(field, list);
    }
}

void AppendIn(FuzzedDataProvider &provider, DataQuery &query, const std::string &field, bool isNot)
{
    uint8_t type = provider.ConsumeIntegralInRange<uint8_t>(VALUE_INT, VALUE_STRING);
    if (type == VALUE_INT) {
        ApplyIn(query, isNot, field, ConsumeList<int>(provider, [&provider]() {
            return provider.ConsumeIntegral<int>();
        }));
    } else if (type == VALUE_INT64) {
        ApplyIn(query, isNot, field, ConsumeList<int64_t>(provider, [&provider]() {
            return provider.ConsumeIntegral<int64_t>();
        }));
    } else if (type == VALUE_DOUBLE) {
        ApplyIn(query, isNot, field, ConsumeList<double>(provider, [&provider]() {
            return provider.ConsumeFloatingPoint<double>();
        }));
    } else {
        ApplyIn(query, isNot, field, ConsumeList<std::string>(provider, [&provider]() {
            return provider.ConsumeRandomLengthString();
        }));
    }
}

void AppendModifier(FuzzedDataProvider &provider, DataQuery &query, uint8_t type, const std::string &field)
{
    switch (type) {
        case PRED_AND:
            query.And();
            break;
        case PRED_OR:
            query.Or();
            break;
        case PRED_BEGIN_GROUP:
            query.BeginGroup();
            break;
        case PRED_END_GROUP:
            query.EndGroup();
            break;
        case PRED_ORDER_BY_ASC:
            query.OrderByAsc(field);
            break;
        case PRED_ORDER_BY_DESC:
            query.OrderByDesc(field);
            break;
        case PRED_ORDER_BY_WRITE_TIME:
            query.OrderByWriteTime(provider.ConsumeBool());
            break;
        default:
            break;
    }
}

void AppendRange(FuzzedDataProvider &provider, DataQuery &query, uint8_t type)
{
    switch (type) {
        case PRED_LIMIT:
            query.Limit(provider.ConsumeIntegral<int>(), provider.ConsumeIntegral<int>());
            break;
        case PRED_KEY_PREFIX:
            query.KeyPrefix(provider.ConsumeRandomLengthString());
            break;
        case PRED_DEVICE_ID:
            query.DeviceId(provider.ConsumeRandomLengthString());
            break;
        case PRED_SUGGEST_INDEX:
            query.SetSuggestIndex(provider.ConsumeRandomLengthString());
            break;
        case PRED_IN_KEYS:
            query.InKeys(ConsumeList<std::string>(provider, [&provider]() {
                return provider.ConsumeRandomLengthString();
            }));
            break;
        default:
            break;
    }
}

void AppendPredicate(FuzzedDataProvider &provider, DataQuery &query)
{
    uint8_t type = provider.ConsumeIntegralInRange<uint8_t>(PRED_EQUAL_TO, PRED_BUTT - 1);
    std::string field = PickField(provider);
    if (type == PRED_EQUAL_TO || type == PRED_NOT_EQUAL_TO) {
        AppendEqual(provider, query, field, type == PRED_NOT_EQUAL_TO);
    } else if (type >= PRED_GREATER_THAN && type <= PRED_LESS_THAN_OR_EQUAL_TO) {
        AppendCompare(provider, query, field, type);
    } else if (type == PRED_IS_NULL) {
        query.IsNull(field);
    } else if (type == PRED_IS_NOT_NULL) {
        query.IsNotNull(field);
    } else if (type == PRED_IN || type == PRED_NOT_IN) {
        AppendIn(provider, query, field, type == PRED_NOT_IN);
    } else if (type == PRED_LIKE) {
        query.Like(field, provider.ConsumeRandomLengthString());
    } else if (type == PRED_UNLIKE) {
        query.Unlike(field, provider.ConsumeRandomLengthString());
    } else if (type <= PRED_ORDER_BY_WRITE_TIME) {
        AppendModifier(provider, query, type, field);
    } else {
        AppendRange(provider, query, type);
    }
}
} // namespace

void SchemaKvstoreFuzzer::SetUpTestCase(const AppId &appId, const StoreId &storeId, KvStoreType type,
    std::shared_ptr<SingleKvStore> &kvStore)
{
    options_.createIfMissing = true;
    options_.encrypt = false;
    options_.autoSync = false;
    options_.securityLevel = S1;
    options_.kvStoreType = type;
    options_.area = EL1;
    options_.schema = SCHEMA_DEFINE;
    options_.baseDir = BASE_DIR_PREFIX + appId.appId;
    mkdir(options_.baseDir.c_str(), DIR_MODE);
    manager_.GetSingleKvStore(options_, appId, storeId, kvStore);
}

void SchemaKvstoreFuzzer::TearDown(const AppId &appId, const StoreId &storeId)
{
    manager_.CloseKvStore(appId, storeId);
    manager_.DeleteKvStore(appId, storeId, options_.baseDir);
}

std::string SchemaKvstoreFuzzer::BuildValue(FuzzedDataProvider &provider)
{
    std::string name = "name_" + std::to_string(provider.ConsumeIntegral<uint16_t>());
    int32_t age = provider.ConsumeIntegral<int32_t>();
    double score = static_cast<double>(provider.ConsumeIntegral<int16_t>()) * SCORE_SCALE;
    bool flag = provider.ConsumeBool();
    return "{\"name\":\"" + name + "\",\"age\":" + std::to_string(age) + ",\"score\":" + std::to_string(score) +
        ",\"flag\":" + (flag ? "true" : "false") + "}";
}

void SchemaKvstoreFuzzer::PrepareEntries(FuzzedDataProvider &provider,
    const std::shared_ptr<SingleKvStore> &kvStore, std::vector<Key> &keys)
{
    for (size_t i = 0; i < ENTRY_COUNT; i++) {
        Key key = { "schema_key_" + std::to_string(i) };
        Value value = { BuildValue(provider) };
        kvStore->Put(key, value);
        keys.push_back(key);
    }
}

void SchemaKvstoreFuzzer::BuildQuery(FuzzedDataProvider &provider, DataQuery &query)
{
    size_t count = provider.ConsumeIntegralInRange<size_t>(MIN_PREDICATE_COUNT, MAX_PREDICATE_COUNT);
    for (size_t i = 0; i < count && provider.remaining_bytes() > 0; i++) {
        AppendPredicate(provider, query);
    }
}

void SchemaKvstoreFuzzer::ExecuteQuery(const std::shared_ptr<SingleKvStore> &kvStore, const DataQuery &query)
{
    std::vector<Entry> entries;
    kvStore->GetEntries(query, entries);
    int count = 0;
    kvStore->GetCount(query, count);
    std::shared_ptr<KvStoreResultSet> resultSet = nullptr;
    if (kvStore->GetResultSet(query, resultSet) == Status::SUCCESS && resultSet != nullptr) {
        kvStore->CloseResultSet(resultSet);
    }
}
} // namespace DistributedKv
} // namespace OHOS
