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

#include <cstdlib>
#include <gtest/gtest.h>

#include "db_common.h"
#include "distributeddb_data_generate_unit_test.h"
#include "distributeddb_tools_unit_test.h"
#include "platform_specific.h"
#include "relational_store_client.h"
#include "relational_store_manager.h"
#include "runtime_context.h"
#include "sqlite_utils.h"
#include "virtual_communicator_aggregator.h"

using namespace testing::ext;
using namespace DistributedDB;
using namespace DistributedDBUnitTest;

namespace {
const std::string TEXT_TABLE = "student_txt";
const std::string ROWID_TABLE = "student_rowid";
const std::string TEXT_LOG = DBCommon::GetLogTableName(TEXT_TABLE);
const std::string ROWID_LOG = DBCommon::GetLogTableName(ROWID_TABLE);
const std::string PRIVACY_TAG = R"({"level":3})";
const TrackerSchema TRACKER = {TEXT_TABLE, {"name"}, {"name"}};
const std::string INSERT_STUDENT = "INSERT INTO student_txt VALUES ('s1', 'Alice')";
const std::string UPDATE_STUDENT = "UPDATE student_txt SET name='Bob' WHERE id='s1'";
const std::string INSERT_INVENTORY = "INSERT INTO student_txt VALUES ('s1', 'Alice'), ('s2', 'Bob'), ('s3', 'Carol')";
constexpr int INVENTORY_SIZE = 3;

class DistributedDBRDBPrivacyTagTest : public testing::Test {
public:
    void SetUp() override;
    void TearDown() override;

protected:
    void UseIndependentStore(DistributedTableMode mode = DistributedTableMode::COLLABORATION);
    void OpenStore();
    void CloseStore();
    testing::AssertionResult Exec(const std::string &sql) const;
    int Count(const std::string &from) const;
    void CheckColumnDefine(const std::string &logTable) const;
    void CheckVersion(const std::string &expected = DBConstant::LOG_TABLE_VERSION_5_11) const;
    void FakeOldLogTable(const std::string &version = DBConstant::LOG_TABLE_VERSION_5_10);
    void ReopenWithVersion(const std::string &version);
    void PresetPrivacyTag(const std::string &logTable, int rows = 1) const;
    void ExpectPrivacyTagCleared(const std::string &logTable, int rows = 1) const;
#ifdef USE_DISTRIBUTEDDB_CLOUD
    void InsertAfterInventory() const;
#endif

    std::string testDir_;
    std::string storeId_;
    RelationalStoreManager manager_ {APP_ID, USER_ID};
    RelationalStoreDelegate::Option option_;
    RelationalStoreDelegate *delegate_ = nullptr;
    sqlite3 *db_ = nullptr;
};

void DistributedDBRDBPrivacyTagTest::SetUp()
{
    std::string dir;
    DistributedDBToolsUnitTest::TestDirInit(dir);
    ASSERT_NE(dir, "/");
    dir += "/privacy_XXXXXX";
    ASSERT_NE(mkdtemp(dir.data()), nullptr);
    testDir_ = dir;

    auto *communicator = new (std::nothrow) VirtualCommunicatorAggregator();
    ASSERT_NE(communicator, nullptr);
    RuntimeContext::GetInstance()->SetCommunicatorAggregator(communicator);
}

void DistributedDBRDBPrivacyTagTest::TearDown()
{
    CloseStore();
    RuntimeContext::GetInstance()->SetCommunicatorAggregator(nullptr);
    if (!testDir_.empty()) {
        EXPECT_EQ(DistributedDBToolsUnitTest::RemoveTestDbFiles(testDir_), E_OK);
        EXPECT_EQ(OS::RemoveDBDirectory(testDir_), E_OK);
    }
}

void DistributedDBRDBPrivacyTagTest::UseIndependentStore(DistributedTableMode mode)
{
    CloseStore();
    option_.tableMode = mode;
    storeId_ = testing::UnitTest::GetInstance()->current_test_info()->name();
    if (mode == DistributedTableMode::SPLIT_BY_DEVICE) {
        storeId_ += "_split";
    }
    ASSERT_NO_FATAL_FAILURE(OpenStore());
    ASSERT_TRUE(Exec("CREATE TABLE student_txt(id TEXT PRIMARY KEY, name TEXT)"));
    ASSERT_TRUE(Exec("CREATE TABLE student_rowid(name TEXT)"));
}

void DistributedDBRDBPrivacyTagTest::OpenStore()
{
    const std::string path = testDir_ + "/" + storeId_ + ".db";
    db_ = RelationalTestUtils::CreateDataBase(path);
    ASSERT_NE(db_, nullptr);
    ASSERT_TRUE(Exec("PRAGMA journal_mode=WAL"));
    ASSERT_EQ(manager_.OpenStore(path, storeId_, option_, delegate_), DBStatus::OK);
    ASSERT_NE(delegate_, nullptr);
}

void DistributedDBRDBPrivacyTagTest::CloseStore()
{
    if (delegate_ != nullptr) {
        EXPECT_EQ(manager_.CloseStore(delegate_), DBStatus::OK);
        delegate_ = nullptr;
    }
    if (db_ != nullptr) {
        EXPECT_EQ(sqlite3_close_v2(db_), SQLITE_OK);
        db_ = nullptr;
    }
}

testing::AssertionResult DistributedDBRDBPrivacyTagTest::Exec(const std::string &sql) const
{
    if (RelationalTestUtils::ExecSql(db_, sql) != SQLITE_OK) {
        return testing::AssertionFailure() << sql << " failed with " << sqlite3_errmsg(db_);
    }
    return testing::AssertionSuccess();
}

int DistributedDBRDBPrivacyTagTest::Count(const std::string &from) const
{
    int count = 0;
    const std::string sql = "SELECT COUNT(*) FROM " + from;
    EXPECT_EQ(SQLiteUtils::GetCountBySql(db_, sql, count), E_OK) << sql;
    return count;
}

void DistributedDBRDBPrivacyTagTest::CheckColumnDefine(const std::string &logTable) const
{
    const std::string column = "pragma_table_info('" + logTable + "') WHERE name='privacy_level'";
    ASSERT_EQ(Count(column), 1) << logTable;
    EXPECT_EQ(Count(column + " AND upper(type)='TEXT' AND dflt_value=quote('')"), 1) << logTable;
}

void DistributedDBRDBPrivacyTagTest::CheckVersion(const std::string &expected) const
{
    std::string version;
    ASSERT_EQ(SQLiteUtils::GetLogTableVersion(db_, version), E_OK);
    EXPECT_EQ(version, expected);
}

void DistributedDBRDBPrivacyTagTest::ReopenWithVersion(const std::string &version)
{
    Key key;
    DBCommon::StringToVector(DBConstant::LOG_TABLE_VERSION_KEY, key);
    ASSERT_EQ(RelationalTestUtils::SetMetaData(db_, key, Value(version.begin(), version.end())), SQLITE_OK);
    ASSERT_NO_FATAL_FAILURE(CheckVersion(version));
    CloseStore();
    ASSERT_NO_FATAL_FAILURE(OpenStore());
    ASSERT_NO_FATAL_FAILURE(CheckVersion());
}

void DistributedDBRDBPrivacyTagTest::FakeOldLogTable(const std::string &version)
{
    // Keep a real log row and mark it so that regenerating the row cannot pass the migration check.
    ASSERT_TRUE(Exec(INSERT_STUDENT));
    ASSERT_TRUE(Exec("UPDATE " + TEXT_LOG + " SET cloud_gid='legacy'"));
    std::string fields = "data_key, device, ori_device, timestamp, wtimestamp, flag, hash_key, cloud_gid";
    std::string schema = "data_key INT NOT NULL, device BLOB, ori_device BLOB, timestamp INT NOT NULL, "
        "wtimestamp INT NOT NULL, flag INT NOT NULL, hash_key BLOB NOT NULL, cloud_gid TEXT";
    if (version == DBConstant::LOG_TABLE_VERSION_5_10) {
        fields += ", extend_field, cursor, version, sharing_resource, status";
        schema += ", extend_field BLOB, cursor INT DEFAULT 0, version TEXT DEFAULT '', "
            "sharing_resource TEXT DEFAULT '', status INT DEFAULT 0";
    }
    // The next UPDATE must use a trigger installed by the upgrader.
    ASSERT_TRUE(Exec("DROP TRIGGER naturalbase_rdb_student_txt_ON_UPDATE"));
    ASSERT_TRUE(Exec("CREATE TEMP TABLE old_rows AS SELECT " + fields + " FROM " + TEXT_LOG));
    ASSERT_TRUE(Exec("DROP TABLE " + TEXT_LOG));
    ASSERT_TRUE(Exec("CREATE TABLE " + TEXT_LOG + "(" + schema + ", PRIMARY KEY(hash_key))"));
    ASSERT_TRUE(Exec("INSERT INTO " + TEXT_LOG + " SELECT * FROM old_rows"));
    ASSERT_EQ(Count("pragma_table_info('" + TEXT_LOG + "') WHERE name='privacy_level'"), 0);
    ASSERT_NO_FATAL_FAILURE(ReopenWithVersion(version));
    ASSERT_NO_FATAL_FAILURE(CheckColumnDefine(TEXT_LOG));
    EXPECT_EQ(Count(TEXT_LOG + " WHERE data_key=1 AND cloud_gid='legacy'"), 1);
    ExpectPrivacyTagCleared(TEXT_LOG);
}

void DistributedDBRDBPrivacyTagTest::PresetPrivacyTag(const std::string &logTable, int rows) const
{
    ASSERT_TRUE(Exec("UPDATE " + logTable + " SET privacy_level='" + PRIVACY_TAG + "'"));
    ASSERT_EQ(Count(logTable + " WHERE privacy_level='" + PRIVACY_TAG + "'"), rows);
}

void DistributedDBRDBPrivacyTagTest::ExpectPrivacyTagCleared(const std::string &logTable, int rows) const
{
    ASSERT_EQ(Count(logTable), rows);
    // IS NOT also catches NULL. A shifted positional INSERT must not turn status into an empty string.
    EXPECT_EQ(Count(logTable + " WHERE privacy_level IS NOT ''"), 0);
    EXPECT_EQ(Count(logTable + " WHERE typeof(status) != 'integer' OR status != 0"), 0);
}

#ifdef USE_DISTRIBUTEDDB_CLOUD
void DistributedDBRDBPrivacyTagTest::InsertAfterInventory() const
{
    // UpsertData inserts a new key through the cloud executor's positional log INSERT.
    TableSchema table;
    table.name = TEXT_TABLE;
    table.fields = {{"id", TYPE_INDEX<std::string>, true}, {"name", TYPE_INDEX<std::string>}};
    ASSERT_EQ(delegate_->SetCloudDbSchema({{table}}), OK);
    const VBucket record = {{"id", std::string("s4")}, {"name", std::string("David")}};
    ASSERT_EQ(delegate_->UpsertData(TEXT_TABLE, {record}), OK);
    ExpectPrivacyTagCleared(TEXT_LOG, INVENTORY_SIZE + 1);
    EXPECT_EQ(Count(TEXT_LOG + " WHERE data_key=(SELECT rowid FROM student_txt WHERE id='s4')"), 1);
}

/**
 * @tc.name: PrivacyTagNewStoreSchema001
 * @tc.desc: Cloud log tables default the privacy tag to empty text.
 * @tc.type: FUNC
 */
HWTEST_F(DistributedDBRDBPrivacyTagTest, PrivacyTagNewStoreSchema001, TestSize.Level0)
{
    ASSERT_NO_FATAL_FAILURE(UseIndependentStore());
    ASSERT_EQ(delegate_->CreateDistributedTable(TEXT_TABLE, CLOUD_COOPERATION), OK);
    CheckColumnDefine(TEXT_LOG);
}
#endif // USE_DISTRIBUTEDDB_CLOUD

#ifdef USE_DISTRIBUTEDDB_DEVICE
/**
 * @tc.name: PrivacyTagNewStoreSchema002
 * @tc.desc: Both device table modes create the privacy column, including after reopening a split store.
 * @tc.type: FUNC
 */
HWTEST_F(DistributedDBRDBPrivacyTagTest, PrivacyTagNewStoreSchema002, TestSize.Level0)
{
    ASSERT_NO_FATAL_FAILURE(UseIndependentStore());
    ASSERT_EQ(delegate_->CreateDistributedTable(TEXT_TABLE, DEVICE_COOPERATION), OK);
    CheckColumnDefine(TEXT_LOG);

    ASSERT_NO_FATAL_FAILURE(UseIndependentStore(DistributedTableMode::SPLIT_BY_DEVICE));
    ASSERT_EQ(delegate_->CreateDistributedTable(TEXT_TABLE, DEVICE_COOPERATION), OK);
    CloseStore();
    ASSERT_NO_FATAL_FAILURE(OpenStore());
    CheckColumnDefine(TEXT_LOG);
}
#endif // USE_DISTRIBUTEDDB_DEVICE

#ifdef USE_DISTRIBUTEDDB_CLOUD
/**
 * @tc.name: PrivacyTagLogTableVersion003
 * @tc.desc: A new distributed table persists log schema version 5.11.
 * @tc.type: FUNC
 */
HWTEST_F(DistributedDBRDBPrivacyTagTest, PrivacyTagLogTableVersion003, TestSize.Level0)
{
    ASSERT_NO_FATAL_FAILURE(UseIndependentStore());
    ASSERT_EQ(delegate_->CreateDistributedTable(TEXT_TABLE, CLOUD_COOPERATION), OK);
    CheckVersion();
}

/**
 * @tc.name: PrivacyTagUpgradeFrom5_10_004
 * @tc.desc: Upgrade a 5.10 log in place and clear a tag with the rebuilt cloud trigger.
 * @tc.type: FUNC
 */
HWTEST_F(DistributedDBRDBPrivacyTagTest, PrivacyTagUpgradeFrom5_10_004, TestSize.Level0)
{
    ASSERT_NO_FATAL_FAILURE(UseIndependentStore());
    ASSERT_EQ(delegate_->CreateDistributedTable(TEXT_TABLE, CLOUD_COOPERATION), OK);
    ASSERT_NO_FATAL_FAILURE(FakeOldLogTable());
    ASSERT_NO_FATAL_FAILURE(PresetPrivacyTag(TEXT_LOG));
    ASSERT_TRUE(Exec(UPDATE_STUDENT));
    ExpectPrivacyTagCleared(TEXT_LOG);
}

/**
 * @tc.name: PrivacyTagUpgradeOlderVersion005
 * @tc.desc: Upgrading a 5.0 log adds each missing column through version 5.11.
 * @tc.type: FUNC
 */
HWTEST_F(DistributedDBRDBPrivacyTagTest, PrivacyTagUpgradeOlderVersion005, TestSize.Level0)
{
    ASSERT_NO_FATAL_FAILURE(UseIndependentStore());
    ASSERT_EQ(delegate_->CreateDistributedTable(TEXT_TABLE, CLOUD_COOPERATION), OK);
    ASSERT_NO_FATAL_FAILURE(FakeOldLogTable("5.0"));
    for (const char *field : {"extend_field", "cursor", "version", "sharing_resource", "status"}) {
        EXPECT_EQ(Count("pragma_table_info('" + TEXT_LOG + "') WHERE name='" + field + "'"), 1) << field;
    }
}

/**
 * @tc.name: PrivacyTagUpgradeIdempotent006
 * @tc.desc: Retrying a 5.10 upgrade keeps exactly one privacy column.
 * @tc.type: FUNC
 */
HWTEST_F(DistributedDBRDBPrivacyTagTest, PrivacyTagUpgradeIdempotent006, TestSize.Level0)
{
    ASSERT_NO_FATAL_FAILURE(UseIndependentStore());
    ASSERT_EQ(delegate_->CreateDistributedTable(TEXT_TABLE, CLOUD_COOPERATION), OK);
    ASSERT_NO_FATAL_FAILURE(FakeOldLogTable());
    ASSERT_NO_FATAL_FAILURE(ReopenWithVersion(DBConstant::LOG_TABLE_VERSION_5_10));
    CheckColumnDefine(TEXT_LOG);
    ExpectPrivacyTagCleared(TEXT_LOG);
}

/**
 * @tc.name: PrivacyTagUpgradePreserveTag007
 * @tc.desc: A partially upgraded store keeps an existing tag while the other log gains the missing column.
 * @tc.type: FUNC
 */
HWTEST_F(DistributedDBRDBPrivacyTagTest, PrivacyTagUpgradePreserveTag007, TestSize.Level0)
{
    ASSERT_NO_FATAL_FAILURE(UseIndependentStore());
    ASSERT_EQ(delegate_->CreateDistributedTable(TEXT_TABLE, CLOUD_COOPERATION), OK);
    ASSERT_EQ(delegate_->CreateDistributedTable(ROWID_TABLE, CLOUD_COOPERATION), OK);
    ASSERT_TRUE(Exec("INSERT INTO student_rowid VALUES ('Alice')"));
    ASSERT_NO_FATAL_FAILURE(PresetPrivacyTag(ROWID_LOG));
    ASSERT_NO_FATAL_FAILURE(FakeOldLogTable());
    CheckColumnDefine(ROWID_LOG);
    EXPECT_EQ(Count(ROWID_LOG + " WHERE data_key=1 AND privacy_level='" + PRIVACY_TAG + "'"), 1);
}

/**
 * @tc.name: PrivacyTagClearByCloudSyncUpdate008
 * @tc.desc: A cloud UPDATE clears only the changed row's tag.
 * @tc.type: FUNC
 */
HWTEST_F(DistributedDBRDBPrivacyTagTest, PrivacyTagClearByCloudSyncUpdate008, TestSize.Level0)
{
    ASSERT_NO_FATAL_FAILURE(UseIndependentStore());
    ASSERT_EQ(delegate_->CreateDistributedTable(TEXT_TABLE, CLOUD_COOPERATION), OK);
    ASSERT_TRUE(Exec(INSERT_STUDENT));
    ASSERT_TRUE(Exec("INSERT INTO student_txt VALUES ('s2', 'Carol')"));
    ASSERT_NO_FATAL_FAILURE(PresetPrivacyTag(TEXT_LOG, 2));

    ASSERT_TRUE(Exec(UPDATE_STUDENT));
    EXPECT_EQ(Count(TEXT_LOG + " WHERE data_key=1 AND privacy_level=''"), 1);
    EXPECT_EQ(Count(TEXT_LOG + " WHERE data_key=2 AND privacy_level='" + PRIVACY_TAG + "'"), 1);
    ASSERT_TRUE(Exec("UPDATE student_txt SET name='David' WHERE id='s2'"));
    ExpectPrivacyTagCleared(TEXT_LOG, 2);
}

/**
 * @tc.name: PrivacyTagClearByCloudSyncUpsert009
 * @tc.desc: A replacement business row hits the cloud INSERT trigger's log conflict branch.
 * @tc.type: FUNC
 */
HWTEST_F(DistributedDBRDBPrivacyTagTest, PrivacyTagClearByCloudSyncUpsert009, TestSize.Level0)
{
    ASSERT_NO_FATAL_FAILURE(UseIndependentStore());
    ASSERT_EQ(delegate_->CreateDistributedTable(TEXT_TABLE, CLOUD_COOPERATION), OK);
    ASSERT_TRUE(Exec(INSERT_STUDENT));
    ASSERT_TRUE(Exec("UPDATE " + TEXT_LOG + " SET cloud_gid='original'"));
    ASSERT_NO_FATAL_FAILURE(PresetPrivacyTag(TEXT_LOG));

    ASSERT_TRUE(Exec("INSERT OR REPLACE INTO student_txt(rowid, id, name) VALUES (2, 's1', 'Bob')"));
    ExpectPrivacyTagCleared(TEXT_LOG);
    EXPECT_EQ(Count(TEXT_LOG + " WHERE data_key=2 AND cloud_gid='original'"), 1);
}
#endif // USE_DISTRIBUTEDDB_CLOUD

#ifdef USE_DISTRIBUTEDDB_DEVICE
/**
 * @tc.name: PrivacyTagClearByCollaborationRowid010
 * @tc.desc: The collaboration rowid trigger clears the existing log entry in place.
 * @tc.type: FUNC
 */
HWTEST_F(DistributedDBRDBPrivacyTagTest, PrivacyTagClearByCollaborationRowid010, TestSize.Level0)
{
    ASSERT_NO_FATAL_FAILURE(UseIndependentStore());
    ASSERT_EQ(delegate_->CreateDistributedTable(ROWID_TABLE, DEVICE_COOPERATION), OK);
    ASSERT_TRUE(Exec("INSERT INTO student_rowid VALUES ('Alice')"));
    ASSERT_NO_FATAL_FAILURE(PresetPrivacyTag(ROWID_LOG));
    ASSERT_TRUE(Exec("UPDATE student_rowid SET name='Bob' WHERE rowid=1"));
    ExpectPrivacyTagCleared(ROWID_LOG);
}

/**
 * @tc.name: PrivacyTagClearByCollaborationNonRowid011
 * @tc.desc: A TEXT key uses the collaboration log INSERT and then its hash conflict update.
 * @tc.type: FUNC
 */
HWTEST_F(DistributedDBRDBPrivacyTagTest, PrivacyTagClearByCollaborationNonRowid011, TestSize.Level0)
{
    ASSERT_NO_FATAL_FAILURE(UseIndependentStore());
    ASSERT_EQ(delegate_->CreateDistributedTable(TEXT_TABLE, DEVICE_COOPERATION), OK);
    ASSERT_TRUE(Exec(INSERT_STUDENT));
    ASSERT_NO_FATAL_FAILURE(ExpectPrivacyTagCleared(TEXT_LOG));
    ASSERT_NO_FATAL_FAILURE(PresetPrivacyTag(TEXT_LOG));

    // DO UPDATE fires the business UPDATE trigger with the same hash_key.
    ASSERT_TRUE(Exec("INSERT INTO student_txt VALUES ('s1', 'Bob') ON CONFLICT(id) DO UPDATE SET name=excluded.name"));
    ExpectPrivacyTagCleared(TEXT_LOG);
    EXPECT_EQ(Count(TEXT_LOG + " WHERE data_key=1 AND cursor=2"), 1);
}

/**
 * @tc.name: PrivacyTagClearByPkChange012
 * @tc.desc: After a primary key change, the log entries for the old and new keys both have empty privacy tags.
 * @tc.type: FUNC
 */
HWTEST_F(DistributedDBRDBPrivacyTagTest, PrivacyTagClearByPkChange012, TestSize.Level0)
{
    ASSERT_NO_FATAL_FAILURE(UseIndependentStore());
    ASSERT_EQ(delegate_->CreateDistributedTable(TEXT_TABLE, DEVICE_COOPERATION), OK);
    ASSERT_TRUE(Exec(INSERT_STUDENT));
    ASSERT_NO_FATAL_FAILURE(PresetPrivacyTag(TEXT_LOG));
    ASSERT_TRUE(Exec("UPDATE student_txt SET id='s2' WHERE id='s1'"));
    ExpectPrivacyTagCleared(TEXT_LOG, 2);
    EXPECT_EQ(Count(TEXT_LOG + " WHERE data_key=-1 AND hash_key=calc_hash('s1', 0)"), 1);
    EXPECT_EQ(Count(TEXT_LOG + " WHERE data_key=1 AND hash_key=calc_hash('s2', 0)"), 1);
}

/**
 * @tc.name: PrivacyTagClearByDeviceTracker013
 * @tc.desc: Updating a tracked column clears the row's privacy tag in the device log.
 * @tc.type: FUNC
 */
HWTEST_F(DistributedDBRDBPrivacyTagTest, PrivacyTagClearByDeviceTracker013, TestSize.Level0)
{
    ASSERT_NO_FATAL_FAILURE(UseIndependentStore());
    ASSERT_EQ(delegate_->CreateDistributedTable(TEXT_TABLE, DEVICE_COOPERATION), OK);
    ASSERT_EQ(delegate_->SetTrackerTable(TRACKER), OK);
    ASSERT_TRUE(Exec(INSERT_STUDENT));
    ASSERT_NO_FATAL_FAILURE(PresetPrivacyTag(TEXT_LOG));
    ASSERT_TRUE(Exec(UPDATE_STUDENT));
    ExpectPrivacyTagCleared(TEXT_LOG);
    EXPECT_EQ(Count(TEXT_LOG + " WHERE json_extract(extend_field, '$.name')='Bob' AND cursor=2"), 1);
}

/**
 * @tc.name: PrivacyTagClearBySplitDevice014
 * @tc.desc: Split device triggers clear tags for both rowid updates and TEXT key changes.
 * @tc.type: FUNC
 */
HWTEST_F(DistributedDBRDBPrivacyTagTest, PrivacyTagClearBySplitDevice014, TestSize.Level0)
{
    ASSERT_NO_FATAL_FAILURE(UseIndependentStore(DistributedTableMode::SPLIT_BY_DEVICE));
    ASSERT_EQ(delegate_->CreateDistributedTable(ROWID_TABLE, DEVICE_COOPERATION), OK);
    ASSERT_TRUE(Exec("INSERT INTO student_rowid VALUES ('Alice')"));
    ASSERT_NO_FATAL_FAILURE(PresetPrivacyTag(ROWID_LOG));
    ASSERT_TRUE(Exec("UPDATE student_rowid SET name='Bob' WHERE rowid=1"));
    ExpectPrivacyTagCleared(ROWID_LOG);

    ASSERT_EQ(delegate_->CreateDistributedTable(TEXT_TABLE, DEVICE_COOPERATION), OK);
    ASSERT_TRUE(Exec(INSERT_STUDENT));
    ASSERT_NO_FATAL_FAILURE(PresetPrivacyTag(TEXT_LOG));
    ASSERT_TRUE(Exec("UPDATE student_txt SET id='s2' WHERE id='s1'"));
    ExpectPrivacyTagCleared(TEXT_LOG, 2);
    EXPECT_EQ(Count(TEXT_LOG + " WHERE data_key=-1"), 1);
    EXPECT_EQ(Count(TEXT_LOG + " WHERE data_key=1"), 1);
}
#endif // USE_DISTRIBUTEDDB_DEVICE

#if defined(USE_DISTRIBUTEDDB_CLOUD) || defined(USE_DISTRIBUTEDDB_DEVICE)
/**
 * @tc.name: PrivacyTagGeneLogForExistedData015
 * @tc.desc: Generating cloud and device logs for pre-existing rows keeps the positional columns aligned.
 * @tc.type: FUNC
 */
HWTEST_F(DistributedDBRDBPrivacyTagTest, PrivacyTagGeneLogForExistedData015, TestSize.Level0)
{
    ASSERT_NO_FATAL_FAILURE(UseIndependentStore());
    ASSERT_TRUE(Exec(INSERT_INVENTORY));
#ifdef USE_DISTRIBUTEDDB_DEVICE
    ASSERT_TRUE(Exec("INSERT INTO student_rowid SELECT name FROM student_txt"));
    ASSERT_EQ(delegate_->CreateDistributedTable(ROWID_TABLE, DEVICE_COOPERATION), OK);
    ExpectPrivacyTagCleared(ROWID_LOG, INVENTORY_SIZE);
    EXPECT_EQ(Count("student_rowid s WHERE EXISTS (SELECT 1 FROM " + ROWID_LOG +
        " WHERE data_key=s.rowid)"), INVENTORY_SIZE);
#endif
#ifdef USE_DISTRIBUTEDDB_CLOUD
    ASSERT_EQ(delegate_->CreateDistributedTable(TEXT_TABLE, CLOUD_COOPERATION), OK);
    ExpectPrivacyTagCleared(TEXT_LOG, INVENTORY_SIZE);
    EXPECT_EQ(Count("student_txt s WHERE EXISTS (SELECT 1 FROM " + TEXT_LOG +
        " WHERE data_key=s.rowid AND hash_key=calc_hash(s.id, 0))"), INVENTORY_SIZE);
    ASSERT_NO_FATAL_FAILURE(InsertAfterInventory());
#endif
}
#endif // USE_DISTRIBUTEDDB_CLOUD || USE_DISTRIBUTEDDB_DEVICE

/**
 * @tc.name: PrivacyTagTrackerInventoryData016
 * @tc.desc: Tracker inventory retains each source row's extended JSON and initializes the new column.
 * @tc.type: FUNC
 */
HWTEST_F(DistributedDBRDBPrivacyTagTest, PrivacyTagTrackerInventoryData016, TestSize.Level0)
{
    ASSERT_NO_FATAL_FAILURE(UseIndependentStore());
    ASSERT_TRUE(Exec(INSERT_INVENTORY));
    ASSERT_EQ(delegate_->SetTrackerTable(TRACKER), WITH_INVENTORY_DATA);
    ExpectPrivacyTagCleared(TEXT_LOG, INVENTORY_SIZE);
    EXPECT_EQ(Count("student_txt s WHERE EXISTS (SELECT 1 FROM " + TEXT_LOG +
        " WHERE data_key=s.rowid AND json_extract(extend_field, '$.name')=s.name)"), INVENTORY_SIZE);

#ifdef USE_DISTRIBUTEDDB_CLOUD
    ASSERT_EQ(delegate_->CreateDistributedTable(TEXT_TABLE, CLOUD_COOPERATION), OK);
    ASSERT_NO_FATAL_FAILURE(InsertAfterInventory());
    EXPECT_EQ(Count(TEXT_LOG + " WHERE json_extract(extend_field, '$.name')='David'"), 1);
#endif
}

/**
 * @tc.name: PrivacyTagUpgradeTrackerOnlyTable017
 * @tc.desc: Upgrade a tracker-only table and exercise the rebuilt simple tracker trigger.
 * @tc.type: FUNC
 */
HWTEST_F(DistributedDBRDBPrivacyTagTest, PrivacyTagUpgradeTrackerOnlyTable017, TestSize.Level0)
{
    ASSERT_NO_FATAL_FAILURE(UseIndependentStore());
    ASSERT_EQ(delegate_->SetTrackerTable(TRACKER), OK);
    ASSERT_NO_FATAL_FAILURE(FakeOldLogTable());
    ASSERT_NO_FATAL_FAILURE(PresetPrivacyTag(TEXT_LOG));
    ASSERT_TRUE(Exec(UPDATE_STUDENT));
    ExpectPrivacyTagCleared(TEXT_LOG);
    EXPECT_EQ(Count(TEXT_LOG + " WHERE json_extract(extend_field, '$.name')='Bob'"), 1);
}

#ifdef USE_DISTRIBUTEDDB_CLOUD
/**
 * @tc.name: PrivacyTagUpgradeVersionAhead018
 * @tc.desc: Opening a 5.12 store normalizes the version without duplicating the column or losing the tag.
 * @tc.type: FUNC
 */
HWTEST_F(DistributedDBRDBPrivacyTagTest, PrivacyTagUpgradeVersionAhead018, TestSize.Level0)
{
    ASSERT_NO_FATAL_FAILURE(UseIndependentStore());
    ASSERT_EQ(delegate_->CreateDistributedTable(TEXT_TABLE, CLOUD_COOPERATION), OK);
    ASSERT_TRUE(Exec(INSERT_STUDENT));
    ASSERT_NO_FATAL_FAILURE(PresetPrivacyTag(TEXT_LOG));
    ASSERT_NO_FATAL_FAILURE(ReopenWithVersion("5.12"));
    CheckColumnDefine(TEXT_LOG);
    EXPECT_EQ(Count(TEXT_LOG + " WHERE privacy_level='" + PRIVACY_TAG + "'"), 1);
    ASSERT_TRUE(Exec(UPDATE_STUDENT));
    ExpectPrivacyTagCleared(TEXT_LOG);
}
#endif // USE_DISTRIBUTEDDB_CLOUD

/**
 * @tc.name: PrivacyTagClearByKnowledgeSource019
 * @tc.desc: Updating a knowledge source field clears the row's privacy tag.
 * @tc.type: FUNC
 */
HWTEST_F(DistributedDBRDBPrivacyTagTest, PrivacyTagClearByKnowledgeSource019, TestSize.Level0)
{
    ASSERT_NO_FATAL_FAILURE(UseIndependentStore());
    const KnowledgeSourceSchema knowledge = {ROWID_TABLE, {"name"}, {"name"}, {}};
    ASSERT_EQ(SetKnowledgeSourceSchema(db_, knowledge), OK);
    ASSERT_TRUE(Exec("INSERT INTO student_rowid VALUES ('Alice')"));
    ASSERT_NO_FATAL_FAILURE(PresetPrivacyTag(ROWID_LOG));
    ASSERT_TRUE(Exec("UPDATE student_rowid SET name='Bob' WHERE rowid=1"));
    ExpectPrivacyTagCleared(ROWID_LOG);
}
} // namespace
