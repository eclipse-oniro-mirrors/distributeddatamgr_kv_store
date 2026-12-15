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

#include "dataquery_fuzzer.h"

#include <cstdint>
#include <string>
#include <vector>

#include "data_query.h"
#include "fuzzer/FuzzedDataProvider.h"

using namespace OHOS::DistributedKv;

namespace OHOS {
// Named constants to avoid magic numbers (G.CNS.02)
constexpr int FUZZ_EQ_VALUE_1 = 1;
constexpr int FUZZ_EQ_VALUE_2 = 2;
constexpr int FUZZ_EQ_VALUE_3 = 3;
constexpr int FUZZ_LIMIT_COUNT = 10;
// For ToString overflow test: 65 iterations × ~85 chars ≈ 5525 > MAX_QUERY_LENGTH(5120)
constexpr int FUZZ_OVERFLOW_LOOP_COUNT = 65;
constexpr int FUZZ_OVERFLOW_STR_LEN = 73;

/*
 * Covers:
 *   data_query.cpp  EqualTo(int)     L81-L89   : ValidateField + AppendCommon<int>    + query_->EqualTo
 *                   EqualTo(int64_t) L91-L99   : ValidateField + AppendCommon<int64_t>+ query_->EqualTo
 *                   EqualTo(double)  L101-L109 : ValidateField + AppendCommon<double> + query_->EqualTo
 *                   EqualTo(string)  L111-L120 : ValidateField + AppendCommonString(4)+ query_->EqualTo
 *                   EqualTo(bool)    L122-L130 : ValidateField + AppendCommonBoolean  + query_->EqualTo
 *                   NotEqualTo(int)     L132-L140
 *                   NotEqualTo(int64_t) L142-L150
 *                   NotEqualTo(double)  L152-L160
 *                   NotEqualTo(string)  L162-L171
 *                   NotEqualTo(bool)    L173-L181
 *                   Reset()          L70-L79   : clears str_, hasKeys_, hasPrefix_, deviceId_, prefix_
 *
 *   Private helpers:
 *                   AppendCommon<T>         L666-L679
 *                   AppendCommonString(4)   L681-L694
 *                   AppendCommonBoolean     L696-L712 (bool true/false branches L707-L710)
 *                   BasicToString<T>        L802-L808
 */
void ComparisonEqualFuzz(FuzzedDataProvider &provider)
{
    DataQuery query;
    std::string field = provider.ConsumeRandomLengthString();
    std::string svalue = provider.ConsumeRandomLengthString();
    int ivalue = provider.ConsumeIntegral<int>();
    int64_t lvalue = provider.ConsumeIntegral<int64_t>();
    double dvalue = provider.ConsumeFloatingPoint<double>();
    bool bvalue = provider.ConsumeBool();

    if (field.empty() || field.find('^') != std::string::npos) {
        field = "fuzz_field";
    }

    // EqualTo: 5 overloads - exercises AppendCommon / AppendCommonString / AppendCommonBoolean
    query.EqualTo(field, ivalue)
         .EqualTo(field, lvalue)
         .EqualTo(field, dvalue)
         .EqualTo(field, svalue)
         .EqualTo(field, true)     // AppendCommonBoolean VALUE_TRUE branch (L707)
         .EqualTo(field, false);   // AppendCommonBoolean VALUE_FALSE branch (L710)

    // NotEqualTo: 5 overloads - same helper paths, different keyword token
    query.NotEqualTo(field, ivalue)
         .NotEqualTo(field, lvalue)
         .NotEqualTo(field, dvalue)
         .NotEqualTo(field, svalue)
         .NotEqualTo(field, bvalue);

    // Reset: L70-L79 - clears all state, rebuilds internal DistributedDB::Query
    query.Reset();

    // Call again after Reset to verify state is fresh
    query.EqualTo(field, ivalue);
}

/*
 * Covers:
 *   data_query.cpp  GreaterThan(int)    L183-L191
 *                   GreaterThan(int64_t)L193-L201
 *                   GreaterThan(double) L203-L211
 *                   GreaterThan(string) L213-L222 : AppendCommonString(4 args)
 *                   LessThan(int)       L224-L232
 *                   LessThan(int64_t)   L234-L242
 *                   LessThan(double)    L244-L252
 *                   LessThan(string)    L254-L263
 *                   GreaterThanOrEqualTo(int)    L265-L273
 *                   GreaterThanOrEqualTo(int64_t)L275-L283
 *                   GreaterThanOrEqualTo(double) L285-L293
 *                   GreaterThanOrEqualTo(string) L295-L304
 *                   LessThanOrEqualTo(int)    L306-L314
 *                   LessThanOrEqualTo(int64_t)L316-L324
 *                   LessThanOrEqualTo(double) L326-L334
 *                   LessThanOrEqualTo(string) L336-L345
 */
void ComparisonRangeFuzz(FuzzedDataProvider &provider)
{
    DataQuery query;
    std::string field = provider.ConsumeRandomLengthString();
    std::string svalue = provider.ConsumeRandomLengthString();
    int ivalue = provider.ConsumeIntegral<int>();
    int64_t lvalue = provider.ConsumeIntegral<int64_t>();
    double dvalue = provider.ConsumeFloatingPoint<double>();

    if (field.empty() || field.find('^') != std::string::npos) {
        field = "fuzz_field";
    }

    // GreaterThan: int (L183), int64_t (L193), double (L203), string (L213)
    query.GreaterThan(field, ivalue)
         .GreaterThan(field, lvalue)
         .GreaterThan(field, dvalue)
         .GreaterThan(field, svalue);

    // LessThan: int (L224), int64_t (L234), double (L244), string (L254)
    query.LessThan(field, ivalue)
         .LessThan(field, lvalue)
         .LessThan(field, dvalue)
         .LessThan(field, svalue);

    // GreaterThanOrEqualTo: int (L265), int64_t (L275), double (L285), string (L295)
    query.GreaterThanOrEqualTo(field, ivalue)
         .GreaterThanOrEqualTo(field, lvalue)
         .GreaterThanOrEqualTo(field, dvalue)
         .GreaterThanOrEqualTo(field, svalue);

    // LessThanOrEqualTo: int (L306), int64_t (L316), double (L326), string (L336)
    query.LessThanOrEqualTo(field, ivalue)
         .LessThanOrEqualTo(field, lvalue)
         .LessThanOrEqualTo(field, dvalue)
         .LessThanOrEqualTo(field, svalue);
}

/*
 * Covers:
 *   data_query.cpp  Between(string, string) L347-L355 : Range() on DistributedDB::Query
 *                   IsNull(string)          L357-L369 : ValidateField + IS_NULL append + EscapeSpace
 *                   IsNotNull(string)       L371-L383 : ValidateField + IS_NOT_NULL append + EscapeSpace
 *
 * Also exercises ValidateField failure path (L795) for empty field names.
 */
void NullabilityAndRangeFuzz(FuzzedDataProvider &provider)
{
    DataQuery query;
    std::string field = provider.ConsumeRandomLengthString();
    std::string low = provider.ConsumeRandomLengthString();
    std::string high = provider.ConsumeRandomLengthString();

    if (field.empty() || field.find('^') != std::string::npos) {
        field = "fuzz_field";
    }

    // Between (L347): builds key range via DistributedDB::Query::Range
    query.Between(low, high);

    // IsNull (L357): ValidateField → append IS_NULL token + EscapeSpace on field
    query.IsNull(field);

    // IsNotNull (L371): ValidateField → append IS_NOT_NULL token + EscapeSpace on field
    query.IsNotNull(field);

    // ValidateField failure: empty field → returns false, nothing appended (L795)
    query.IsNull("");
    query.IsNotNull("");
}

/*
 * Covers:
 *   data_query.cpp  In(int)     L385-L394 : AppendCommonList<int>    + query_->In
 *                   In(int64_t) L396-L405 : AppendCommonList<int64_t>+ query_->In
 *                   In(double)  L407-L416 : AppendCommonList<double> + query_->In
 *                   In(string)  L418-L428 : AppendCommonListString   + query_->In
 *                   NotIn(int)     L430-L439
 *                   NotIn(int64_t) L441-L450
 *                   NotIn(double)  L452-L461
 *                   NotIn(string)  L463-L473
 *
 *   Private helpers:
 *                   AppendCommonList<T>     L726-L745 : START_IN, loop BasicToString, END_IN
 *                   AppendCommonListString  L747-L766 : START_IN, loop EscapeSpace, END_IN
 */
void InNotInFuzz(FuzzedDataProvider &provider)
{
    DataQuery query;
    std::string field = provider.ConsumeRandomLengthString();
    if (field.empty() || field.find('^') != std::string::npos) {
        field = "fuzz_field";
    }

    // In(int): exercises AppendCommonList<int> (L726), BasicToString<int> (L802)
    std::vector<int> intList = {
        provider.ConsumeIntegral<int>(), provider.ConsumeIntegral<int>()
    };
    query.In(field, intList);

    // In(int64_t): exercises AppendCommonList<int64_t> (L726)
    std::vector<int64_t> longList = {
        provider.ConsumeIntegral<int64_t>(), provider.ConsumeIntegral<int64_t>()
    };
    query.In(field, longList);

    // In(double): exercises AppendCommonList<double> (L726)
    std::vector<double> doubleList = {
        provider.ConsumeFloatingPoint<double>(), provider.ConsumeFloatingPoint<double>()
    };
    query.In(field, doubleList);

    // In(string): exercises AppendCommonListString (L747) with EscapeSpace on each string
    std::string sv1 = provider.ConsumeRandomLengthString();
    std::string sv2 = provider.ConsumeRandomLengthString();
    std::vector<std::string> strList = { sv1, sv2 };
    query.In(field, strList);

    // NotIn: same helper paths as In, different keyword token
    query.NotIn(field, intList);
    query.NotIn(field, longList);
    query.NotIn(field, doubleList);
    query.NotIn(field, strList);
}

/*
 * Covers:
 *   data_query.cpp  Like(string, string)   L475-L484 : AppendCommonString(3 args) + query_->Like
 *                   Unlike(string, string) L486-L495 : AppendCommonString(3 args) + query_->NotLike
 *
 *   Private helpers:
 *                   AppendCommonString(3 args) L714-L724 : keyword + EscapeSpace(field) + EscapeSpace(value)
 *
 * Note: Like/Unlike use the 3-arg AppendCommonString (without fieldType), distinct from the 4-arg
 * variant used by EqualTo/NotEqualTo/GreaterThan etc.
 */
void TextMatchFuzz(FuzzedDataProvider &provider)
{
    DataQuery query;
    std::string field = provider.ConsumeRandomLengthString();
    std::string pattern = provider.ConsumeRandomLengthString();
    if (field.empty() || field.find('^') != std::string::npos) {
        field = "fuzz_field";
    }

    // Like (L475): exercises 3-arg AppendCommonString
    query.Like(field, pattern);

    // Unlike (L486): exercises 3-arg AppendCommonString with NOT_LIKE keyword
    query.Unlike(field, pattern);

    // ValidateField failure for empty field (L795 false branch)
    query.Like("", pattern);
    query.Unlike("", pattern);
}

/*
 * Covers:
 *   data_query.cpp  And()              L497-L503 : appends AND token
 *                   Or()               L505-L511 : appends OR token
 *                   OrderByAsc(string) L513-L525 : ValidateField + ASC token + EscapeSpace
 *                   OrderByDesc(string)L527-L539 : ValidateField + DESC token + EscapeSpace
 *                   OrderByWriteTime(bool) L541-L549:
 *                     isAsc=true  → appends IS_ASC  (L546 ternary true branch)
 *                     isAsc=false → appends IS_DESC (L546 ternary false branch)
 *                   Limit(number, offset) L551-L565:
 *                     negative number → early return L553-L556
 *                     negative offset → early return L553-L556
 *                     valid (≥0, ≥0)  → normal path L557-L563
 *                   BeginGroup() L567-L573 : appends BEGIN_GROUP token
 *                   EndGroup()   L575-L581 : appends END_GROUP token
 */
void LogicalAndOrderFuzz(FuzzedDataProvider &provider)
{
    DataQuery query;
    std::string field = provider.ConsumeRandomLengthString();
    if (field.empty() || field.find('^') != std::string::npos) {
        field = "fuzz_field";
    }
    // Consume as uint8_t to guarantee ≥ 0 for Limit
    int number = provider.ConsumeIntegral<uint8_t>();
    int offset = provider.ConsumeIntegral<uint8_t>();

    // BeginGroup (L567) + condition + EndGroup (L575)
    query.BeginGroup()
         .EqualTo(field, FUZZ_EQ_VALUE_1)
         .EndGroup();

    // And (L497) + Or (L505) logical connectors
    query.EqualTo(field, FUZZ_EQ_VALUE_1)
         .And()
         .EqualTo(field, FUZZ_EQ_VALUE_2)
         .Or()
         .EqualTo(field, FUZZ_EQ_VALUE_3);

    // OrderByAsc (L513) and OrderByDesc (L527)
    query.OrderByAsc(field)
         .OrderByDesc(field);

    // OrderByWriteTime: isAsc=true → IS_ASC branch (L546)
    query.OrderByWriteTime(true);
    // OrderByWriteTime: isAsc=false → IS_DESC branch (L546)
    query.OrderByWriteTime(false);

    // Limit: valid (≥0, ≥0) → normal path appends LIMIT token (L557-L563)
    query.Limit(number, offset);

    // Limit: negative number → early return at L553-L556
    query.Limit(-1, 0);

    // Limit: negative offset → early return at L553-L556
    query.Limit(0, -1);
}

/*
 * Covers:
 *   data_query.cpp  KeyPrefix(string)       L583-L596 : ValidateField + KEY_PREFIX + stores prefix_
 *                   DeviceId(string)        L598-L612 : ValidateField + DEVICE_ID prepended to str_
 *                   SetSuggestIndex(string) L614-L626 : ValidateField + SUGGEST_INDEX + EscapeSpace
 *                   InKeys(vector<string>)  L628-L654 :
 *                     empty keys list → early return L630-L632
 *                     hasKeys_ already true → early return L634-L636
 *                     normal path: sets hasKeys_, appends IN_KEYS + key list
 */
void KeyAndDeviceFuzz(FuzzedDataProvider &provider)
{
    DataQuery query;
    std::string prefix = provider.ConsumeRandomLengthString();
    std::string device = provider.ConsumeRandomLengthString();
    std::string index = provider.ConsumeRandomLengthString();

    if (prefix.empty() || prefix.find('^') != std::string::npos) {
        prefix = "fuzz_prefix";
    }
    if (device.empty() || device.find('^') != std::string::npos) {
        device = "fuzz_device";
    }
    if (index.empty() || index.find('^') != std::string::npos) {
        index = "fuzz_index";
    }

    // KeyPrefix (L583): stores prefix_ and sets hasPrefix_ = true
    query.KeyPrefix(prefix);

    // DeviceId (L598): prepends DEVICE_ID clause to str_ (modifies str_ prefix, not appends)
    query.DeviceId(device);

    // SetSuggestIndex (L614): appends SUGGEST_INDEX token
    query.SetSuggestIndex(index);

    // InKeys: normal path (L628) - appends IN_KEYS list, sets hasKeys_ = true
    std::string k1 = provider.ConsumeRandomLengthString();
    std::string k2 = provider.ConsumeRandomLengthString();
    if (k1.empty() || k1.find('^') != std::string::npos) {
        k1 = "fuzz_key1";
    }
    if (k2.empty() || k2.find('^') != std::string::npos) {
        k2 = "fuzz_key2";
    }
    std::vector<std::string> keys = { k1, k2 };
    query.InKeys(keys);

    // InKeys: second call with hasKeys_=true → early return at L634-L636
    query.InKeys(keys);

    // InKeys: empty list → early return at L630-L632
    std::vector<std::string> emptyKeys;
    query.InKeys(emptyKeys);
}

/*
 * Covers:
 *   data_query.cpp  EscapeSpace(string) L768-L791:
 *                     empty input  → replaced with EMPTY_STRING "^EMPTY_STRING" (L770-L772)
 *                     input has "^"→ replace each "^" with "(^)" (L775-L781)
 *                     input has " "→ replace each " " with "^^" (L783-L790)
 *                   ValidateField(string) L793-L800:
 *                     field.empty() → returns false (L795)
 *                     field contains "^" (SPECIAL) → returns false (L795)
 *                     valid field → returns true (L799)
 */
void ValidateAndEscapeFuzz(FuzzedDataProvider &provider)
{
    DataQuery query;

    // ValidateField failure: empty field → false branch (L795)
    query.EqualTo("", 1);
    query.GreaterThan("", 1);
    query.IsNull("");
    query.OrderByAsc("");

    // ValidateField failure: field contains "^" → false branch (L795)
    query.EqualTo("bad^field", 1);
    query.GreaterThan("fie^ld", std::string("value"));

    // ValidateField success + EscapeSpace: field with spaces (spaces → "^^" in L788)
    query.EqualTo("field with spaces", 1);
    query.IsNull("field with spaces");

    // EscapeSpace: value is empty string → EMPTY_STRING substitution (L770-L772)
    // (AppendCommonString(4) calls EscapeSpace on value)
    query.EqualTo("fuzz_field", std::string(""));

    // EscapeSpace: value contains "^" → "(^)" replacement (L779)
    query.EqualTo("fuzz_field", std::string("value^with^caret"));

    // EscapeSpace: value contains " " → "^^" replacement (L788)
    query.EqualTo("fuzz_field", std::string("value with spaces"));

    // EscapeSpace: value contains both "^" and " "
    query.EqualTo("fuzz_field", std::string("value ^ with ^ and spaces"));

    // Like uses AppendCommonString(3 args) which also calls EscapeSpace on both field and value
    query.Like("fuzz field", "pattern with spaces");
    query.Like("fuzz_field", "pattern^with^caret");

    // InKeys key list: keys with spaces go through EscapeSpace in InKeys loop (L645-L649)
    std::vector<std::string> specialKeys = { "key with space", "key^no" };
    // "key^no" fails ValidateField inside InKeys loop (L645), "key with space" succeeds
    query.InKeys(specialKeys);
}

/*
 * Covers:
 *   data_query.cpp  ToString() L656-L664:
 *                     normal path: str_.length() ≤ MAX_QUERY_LENGTH(5120) → returns string (L662-L663)
 *                     overflow path: str_.length() > 5120 → logs error, returns "" (L658-L660)
 *                   Reset() L70-L79: verify state cleared
 */
void ToStringAndResetFuzz(FuzzedDataProvider &provider)
{
    DataQuery query;
    std::string field = "fuzz_field";
    std::string value = provider.ConsumeRandomLengthString();

    // Normal ToString (L662): short query → returns non-empty string
    query.EqualTo(field, value);
    query.ToString();

    // Reset (L70): clears str_, hasKeys_, hasPrefix_, deviceId_, prefix_, rebuilds query_
    query.Reset();

    // ToString after Reset (L662): empty str_ → returns ""
    query.ToString();

    // Build query exceeding MAX_QUERY_LENGTH (5*1024=5120 bytes) to trigger overflow path (L658-L660):
    // Explicit std::string to avoid implicit bool overload resolution (-Wstring-conversion)
    const std::string longVal(FUZZ_OVERFLOW_STR_LEN, 'a');
    for (int i = 0; i < FUZZ_OVERFLOW_LOOP_COUNT; i++) {
        query.EqualTo(field, longVal);
    }
    // str_.length() > MAX_QUERY_LENGTH → returns empty string (L658-L660)
    query.ToString();

    query.Reset();
}

/*
 * Exercises chained condition operators together to cover private helpers:
 *   AppendCommon L666-L679, AppendCommonString L681-L694/L714-L724,
 *   AppendCommonBoolean L696-L712, BasicToString L802-L808
 */
void CompositeQueryConditionsFuzz(FuzzedDataProvider &provider)
{
    DataQuery query;
    std::string field = provider.ConsumeRandomLengthString();
    std::string sval = provider.ConsumeRandomLengthString();
    int ival = provider.ConsumeIntegral<int>();
    int64_t lval = provider.ConsumeIntegral<int64_t>();
    bool bval = provider.ConsumeBool();
    if (field.empty() || field.find('^') != std::string::npos) {
        field = "fuzz_field";
    }
    query.BeginGroup()
         .EqualTo(field, ival)
         .Or()
         .EqualTo(field, lval)
         .Or()
         .EqualTo(field, sval)
         .Or()
         .EqualTo(field, bval)
         .EndGroup()
         .And()
         .GreaterThan(field, ival)
         .And()
         .LessThan(field, ival)
         .And()
         .GreaterThanOrEqualTo(field, lval)
         .And()
         .LessThanOrEqualTo(field, lval)
         .And()
         .NotEqualTo(field, sval)
         .And()
         .IsNull(field)
         .Or()
         .IsNotNull(field)
         .And()
         .Like(field, sval)
         .And()
         .Unlike(field, sval)
         .OrderByAsc(field)
         .OrderByDesc(field)
         .OrderByWriteTime(bval)
         .SetSuggestIndex(field)
         .Limit(FUZZ_LIMIT_COUNT, 0);
    query.ToString();
    query.Reset();
}

/*
 * Exercises list/key operators to cover private helpers:
 *   AppendCommonList L726-L745, AppendCommonListString L747-L766,
 *   EscapeSpace L768-L791, Between L347
 */
void CompositeQueryListKeysFuzz(FuzzedDataProvider &provider)
{
    DataQuery query;
    std::string field = provider.ConsumeRandomLengthString();
    std::string sval = provider.ConsumeRandomLengthString();
    std::string low = provider.ConsumeRandomLengthString();
    std::string high = provider.ConsumeRandomLengthString();
    int ival = provider.ConsumeIntegral<int>();
    int64_t lval = provider.ConsumeIntegral<int64_t>();
    double dval = provider.ConsumeFloatingPoint<double>();
    if (field.empty() || field.find('^') != std::string::npos) {
        field = "fuzz_field";
    }
    query.Between(low, high);
    query.Reset();
    std::vector<int> iList = { ival, ival + 1 };
    std::vector<int64_t> lList = { lval, lval - 1 };
    std::vector<double> dList = { dval };
    std::vector<std::string> sList = { sval, field };
    query.In(field, iList)
         .In(field, lList)
         .In(field, dList)
         .In(field, sList)
         .NotIn(field, iList)
         .NotIn(field, lList)
         .NotIn(field, dList)
         .NotIn(field, sList)
         .ToString();
    query.Reset();
    std::string device = provider.ConsumeRandomLengthString();
    std::string prefix = provider.ConsumeRandomLengthString();
    if (device.empty() || device.find('^') != std::string::npos) {
        device = "fuzz_device";
    }
    if (prefix.empty() || prefix.find('^') != std::string::npos) {
        prefix = "fuzz_prefix";
    }
    std::vector<std::string> keys = { field, prefix };
    query.DeviceId(device)
         .KeyPrefix(prefix)
         .InKeys(keys)
         .ToString();
}
} // namespace OHOS

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Run your code on data */
    FuzzedDataProvider provider(data, size);
    OHOS::ComparisonEqualFuzz(provider);
    OHOS::ComparisonRangeFuzz(provider);
    OHOS::NullabilityAndRangeFuzz(provider);
    OHOS::InNotInFuzz(provider);
    OHOS::TextMatchFuzz(provider);
    OHOS::LogicalAndOrderFuzz(provider);
    OHOS::KeyAndDeviceFuzz(provider);
    OHOS::ValidateAndEscapeFuzz(provider);
    OHOS::ToStringAndResetFuzz(provider);
    OHOS::CompositeQueryConditionsFuzz(provider);
    OHOS::CompositeQueryListKeysFuzz(provider);
    return 0;
}
