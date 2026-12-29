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

#ifndef OHOS_DISTRIBUTED_DATA_FRAMEWORKS_KVDB_STORE_RESULT_SET_DECORATOR_H
#define OHOS_DISTRIBUTED_DATA_FRAMEWORKS_KVDB_STORE_RESULT_SET_DECORATOR_H

#include <memory>
#include <string>

#include "kv_fault_injector.h"
#include "kvstore_result_set.h"

namespace OHOS::DistributedKv {

class KvStoreResultSetDecorator final : public KvStoreResultSet {
public:
    KvStoreResultSetDecorator(std::shared_ptr<KvStoreResultSet> inner, std::shared_ptr<KvFaultInjector> injector)
        : innerHolder_(std::move(inner)), inner_(*innerHolder_), injector_(std::move(injector))
    {
    }
    ~KvStoreResultSetDecorator() override = default;

    int GetCount() const override
    {
        KV_FAULT_INJECT_HIT(injector_, RESULT_SET_READ, "GetCount", INVALID_COUNT)
        return inner_.GetCount();
    }

    int GetPosition() const override
    {
        KV_FAULT_INJECT_HIT(injector_, RESULT_SET_READ, "GetPosition", INVALID_POSITION)
        return inner_.GetPosition();
    }

    bool MoveToFirst() override
    {
        KV_FAULT_INJECT_HIT(injector_, RESULT_SET_READ, "MoveToFirst", false)
        return inner_.MoveToFirst();
    }

    bool MoveToLast() override
    {
        KV_FAULT_INJECT_HIT(injector_, RESULT_SET_READ, "MoveToLast", false)
        return inner_.MoveToLast();
    }

    bool MoveToNext() override
    {
        KV_FAULT_INJECT_HIT(injector_, RESULT_SET_READ, "MoveToNext", false)
        return inner_.MoveToNext();
    }

    bool MoveToPrevious() override
    {
        KV_FAULT_INJECT_HIT(injector_, RESULT_SET_READ, "MoveToPrevious", false)
        return inner_.MoveToPrevious();
    }

    bool Move(int offset) override
    {
        KV_FAULT_INJECT_HIT(injector_, RESULT_SET_READ, "Move", false)
        return inner_.Move(offset);
    }

    bool MoveToPosition(int position) override
    {
        KV_FAULT_INJECT_HIT(injector_, RESULT_SET_READ, "MoveToPosition", false)
        return inner_.MoveToPosition(position);
    }

    bool IsFirst() const override
    {
        KV_FAULT_INJECT_HIT(injector_, RESULT_SET_READ, "IsFirst", false)
        return inner_.IsFirst();
    }

    bool IsLast() const override
    {
        KV_FAULT_INJECT_HIT(injector_, RESULT_SET_READ, "IsLast", false)
        return inner_.IsLast();
    }

    bool IsBeforeFirst() const override
    {
        KV_FAULT_INJECT_HIT(injector_, RESULT_SET_READ, "IsBeforeFirst", false)
        return inner_.IsBeforeFirst();
    }

    bool IsAfterLast() const override
    {
        KV_FAULT_INJECT_HIT(injector_, RESULT_SET_READ, "IsAfterLast", false)
        return inner_.IsAfterLast();
    }

    Status GetEntry(Entry &entry) const override
    {
        KV_FAULT_INJECT_HIT(injector_, RESULT_SET_READ, "GetEntry", Status::DATA_CORRUPTED)
        return inner_.GetEntry(entry);
    }

    Status Close() override
    {
        KV_FAULT_INJECT_METHOD(injector_, "Close", Status::DATA_CORRUPTED)
        return inner_.Close();
    }

    bool IsSchemaStore() override
    {
        KV_FAULT_INJECT_HIT(injector_, RESULT_SET_READ, "IsSchemaStore", false)
        return inner_.IsSchemaStore();
    }

private:
    [[maybe_unused]] std::shared_ptr<KvStoreResultSet> innerHolder_;
    KvStoreResultSet &inner_;
    [[maybe_unused]] std::shared_ptr<KvFaultInjector> injector_;
};

}

#endif
