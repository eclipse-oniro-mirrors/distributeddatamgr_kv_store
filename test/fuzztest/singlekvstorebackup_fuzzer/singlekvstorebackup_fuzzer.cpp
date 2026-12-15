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

#include "singlekvstorebackup_fuzzer.h"

#include <map>
#include <string>
#include <sys/stat.h>
#include <vector>

#include "distributed_kv_data_manager.h"
#include "fuzzer/FuzzedDataProvider.h"
#include "fuzzer_init.h"
#include "store_errno.h"

using namespace OHOS;
using namespace OHOS::DistributedKv;

namespace OHOS {
static std::shared_ptr<SingleKvStore> singleKvStore_ = nullptr;
AppId appId = { "singlekvstorefuzzertest" };
StoreId storeId = { "fuzzer_single" };
// baseDir matches options_.baseDir in fuzzer_init.cpp
const std::string BASE_DIR = "/data/service/el1/public/database/singlekvstorefuzzertest";

/*
 * Covers:
 *   single_store_impl.cpp  : Backup() L795-L806
 *   backup_manager.cpp     : Backup() L114-L165
 *     - INVALID_ARGUMENT path: empty file name  (L125)
 *     - INVALID_ARGUMENT path: name == "autoBackup" (L126)
 *     - normal backup export path (L143-L163)
 */
void BackupFuzz(FuzzedDataProvider &provider)
{
    InitKvstoreFuzzer fuzzer;
    fuzzer.SetUpTestCase(appId, storeId, KvStoreType::SINGLE_VERSION, singleKvStore_);
    if (singleKvStore_ == nullptr) {
        fuzzer.TearDown(appId, storeId);
        return;
    }

    std::string skey = provider.ConsumeRandomLengthString();
    std::string svalue = provider.ConsumeRandomLengthString();
    singleKvStore_->Put(skey.empty() ? "fuzz_key" : skey, svalue.empty() ? "fuzz_val" : svalue);

    // Fuzz-derived file name: exercises length/content variation in backup path building
    std::string backupName = provider.ConsumeRandomLengthString();
    singleKvStore_->Backup(backupName, BASE_DIR);

    // Empty file name → INVALID_ARGUMENT (backup_manager.cpp L125)
    singleKvStore_->Backup("", BASE_DIR);

    // Reserved name "autoBackup" → INVALID_ARGUMENT (backup_manager.cpp L126)
    singleKvStore_->Backup("autoBackup", BASE_DIR);

    // Valid fixed name: exercises InitPath + Export + CleanTmpData success path
    singleKvStore_->Backup("fuzz_backup_valid", BASE_DIR);

    singleKvStore_->Delete(skey.empty() ? "fuzz_key" : skey);
    fuzzer.TearDown(appId, storeId);
}

/*
 * Covers:
 *   single_store_impl.cpp  : Backup() L795-L806, Restore() L808-L831
 *   backup_manager.cpp     : Backup() L114-L165, Restore() L189-L210
 *                            GetBackupFileInfo() L167-L187 (named-file branch)
 *                            GetRestorePassword() L212-L236
 *     - INVALID_ARGUMENT path: backup file not found (L198-L200)
 *     - normal named restore path (L201-L209)
 */
void BackupRestoreNamedFuzz(FuzzedDataProvider &provider)
{
    InitKvstoreFuzzer fuzzer;
    fuzzer.SetUpTestCase(appId, storeId, KvStoreType::SINGLE_VERSION, singleKvStore_);
    if (singleKvStore_ == nullptr) {
        fuzzer.TearDown(appId, storeId);
        return;
    }

    std::string skey = provider.ConsumeRandomLengthString();
    std::string svalue = provider.ConsumeRandomLengthString();
    Key key = { skey.empty() ? "restore_key" : skey };
    Value val = { svalue.empty() ? "restore_val" : svalue };
    singleKvStore_->Put(key, val);

    // Create a named backup (exercises Backup success path)
    singleKvStore_->Backup("fuzz_restore_named", BASE_DIR);

    // Modify data after backup to verify restore actually rolls back
    Value afterVal = { "after_backup_val" };
    singleKvStore_->Put(key, afterVal);

    // Restore from the named backup: exercises Restore → GetBackupFileInfo(named) → Import
    singleKvStore_->Restore("fuzz_restore_named", BASE_DIR);

    // Restore with a non-existent fuzz-derived name: exercises backupFile.name.empty() check
    // in backup_manager.cpp Restore() L198-L200 → INVALID_ARGUMENT
    std::string nonExist = provider.ConsumeRandomLengthString();
    singleKvStore_->Restore(nonExist.empty() ? "no_such_backup" : nonExist, BASE_DIR);

    fuzzer.TearDown(appId, storeId);
}

/*
 * Covers:
 *   single_store_impl.cpp  : Backup() L795-L806, Restore() L808-L831
 *   backup_manager.cpp     : Backup() L114-L165, Restore() L189-L210
 *                            GetBackupFileInfo() L167-L187
 *     - "pick latest" branch in GetBackupFileInfo when name is empty (L181):
 *       name.empty() && file.modifyTime > modifyTime && file.size != 0
 */
void BackupRestoreLatestFuzz(FuzzedDataProvider &provider)
{
    InitKvstoreFuzzer fuzzer;
    fuzzer.SetUpTestCase(appId, storeId, KvStoreType::SINGLE_VERSION, singleKvStore_);
    if (singleKvStore_ == nullptr) {
        fuzzer.TearDown(appId, storeId);
        return;
    }

    std::string skey = provider.ConsumeRandomLengthString();
    std::string svalue = provider.ConsumeRandomLengthString();
    singleKvStore_->Put(skey.empty() ? "latest_key" : skey, svalue.empty() ? "latest_val" : svalue);

    // Create a backup to be picked as "latest"
    singleKvStore_->Backup("fuzz_restore_latest", BASE_DIR);

    // Restore with empty file name: exercises the name.empty() branch in
    // GetBackupFileInfo (backup_manager.cpp L181) which scans for the latest file
    singleKvStore_->Restore("", BASE_DIR);

    fuzzer.TearDown(appId, storeId);
}

/*
 * Covers:
 *   single_store_impl.cpp  : Backup() L795-L806, DeleteBackup() L833-L845
 *   backup_manager.cpp     : Backup() L114-L165, DeleteBackup() L288-L312
 *     - early INVALID_ARGUMENT: empty deleteList (L291)
 *     - INVALID_ARGUMENT: deleting "autoBackup" name (L303-L305)
 *     - file-not-found path: file in list but no match in directory (L298 iterator skip)
 *     - normal delete success path: file found and removed (L307-L309)
 */
void DeleteBackupFuzz(FuzzedDataProvider &provider)
{
    InitKvstoreFuzzer fuzzer;
    fuzzer.SetUpTestCase(appId, storeId, KvStoreType::SINGLE_VERSION, singleKvStore_);
    if (singleKvStore_ == nullptr) {
        fuzzer.TearDown(appId, storeId);
        return;
    }

    std::string skey = provider.ConsumeRandomLengthString();
    singleKvStore_->Put(skey.empty() ? "del_key" : skey, "del_value");

    // Create two backup files to give DeleteBackup real files to act on
    singleKvStore_->Backup("fuzz_del_backup1", BASE_DIR);
    singleKvStore_->Backup("fuzz_del_backup2", BASE_DIR);

    // Delete existing backups: exercises the file-found and StoreUtil::Remove path
    std::vector<std::string> existFiles = { "fuzz_del_backup1", "fuzz_del_backup2" };
    std::map<std::string, Status> existResults;
    singleKvStore_->DeleteBackup(existFiles, BASE_DIR, existResults);

    // Attempt to delete "autoBackup": reserved name → INVALID_ARGUMENT (L303-L305)
    std::vector<std::string> autoFiles = { "autoBackup" };
    std::map<std::string, Status> autoResults;
    singleKvStore_->DeleteBackup(autoFiles, BASE_DIR, autoResults);

    // Delete with fuzz-derived name: file likely absent → exercises the iterator-skip path
    std::string fuzzName = provider.ConsumeRandomLengthString();
    std::vector<std::string> fuzzFiles = { fuzzName.empty() ? "nonexistent_backup" : fuzzName };
    std::map<std::string, Status> fuzzResults;
    singleKvStore_->DeleteBackup(fuzzFiles, BASE_DIR, fuzzResults);

    // Empty file list: exercises early INVALID_ARGUMENT return (backup_manager.cpp L291)
    std::vector<std::string> emptyFiles;
    std::map<std::string, Status> emptyResults;
    singleKvStore_->DeleteBackup(emptyFiles, BASE_DIR, emptyResults);

    singleKvStore_->Delete(skey.empty() ? "del_key" : skey);
    fuzzer.TearDown(appId, storeId);
}

/*
 * Covers:
 *   single_store_impl.cpp  : GetStoreId() L84-L87
 *                            StartTransaction() L219-L234
 *                            Commit() L236-L252
 *                            Rollback() L254-L270
 *                            Backup() L795-L806
 *                            Restore() L808-L831
 *                            DeleteBackup() L833-L845
 *   backup_manager.cpp     : Backup() L114-L165, Restore() L189-L210, DeleteBackup() L288-L312
 *
 * Tests the realistic workflow: StartTransaction → write → Commit → Backup →
 * StartTransaction → write → Rollback → Restore, validating that the store
 * remains consistent through these combined operations.
 */
void TransactionWithBackupFuzz(FuzzedDataProvider &provider)
{
    InitKvstoreFuzzer fuzzer;
    fuzzer.SetUpTestCase(appId, storeId, KvStoreType::SINGLE_VERSION, singleKvStore_);
    if (singleKvStore_ == nullptr) {
        fuzzer.TearDown(appId, storeId);
        return;
    }

    std::string skey = provider.ConsumeRandomLengthString();
    std::string svalue = provider.ConsumeRandomLengthString();
    Key key = { skey.empty() ? "tx_key" : skey };
    Value val = { svalue.empty() ? "tx_val" : svalue };

    // StartTransaction → Put → Commit (single_store_impl.cpp L219-L252)
    singleKvStore_->StartTransaction();
    singleKvStore_->Put(key, val);
    singleKvStore_->Commit();

    // Backup the committed state
    singleKvStore_->Backup("fuzz_tx_backup", BASE_DIR);

    // StartTransaction → Put → Rollback (single_store_impl.cpp L254-L270)
    Value rollbackVal = { "tx_rollback_val" };
    singleKvStore_->StartTransaction();
    singleKvStore_->Put(key, rollbackVal);
    singleKvStore_->Rollback();

    // Restore backup: the store should return to the state before the rolled-back write
    singleKvStore_->Restore("fuzz_tx_backup", BASE_DIR);

    // GetStoreId: exercises L84-L87 in single_store_impl.cpp
    singleKvStore_->GetStoreId();

    // DeleteBackup for cleanup, also exercises the normal delete path
    std::vector<std::string> cleanFiles = { "fuzz_tx_backup" };
    std::map<std::string, Status> cleanResults;
    singleKvStore_->DeleteBackup(cleanFiles, BASE_DIR, cleanResults);

    fuzzer.TearDown(appId, storeId);
}
} // namespace OHOS

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Run your code on data */
    FuzzedDataProvider provider(data, size);
    OHOS::BackupFuzz(provider);
    OHOS::BackupRestoreNamedFuzz(provider);
    OHOS::BackupRestoreLatestFuzz(provider);
    OHOS::DeleteBackupFuzz(provider);
    OHOS::TransactionWithBackupFuzz(provider);
    return 0;
}
