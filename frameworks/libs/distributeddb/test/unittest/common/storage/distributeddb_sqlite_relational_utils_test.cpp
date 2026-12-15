/*
 * Copyright (c) 2024 Huawei Device Co., Ltd.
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

#include <gtest/gtest.h>

#include "cloud_db_constant.h"
#include "cloud_db_types.h"
#include "cloud_sync_log_table_manager.h"
#include "db_common.h"
#include "db_constant.h"
#include "distributeddb_tools_unit_test.h"
#include "relational_schema_object.h"
#include "runtime_config.h"
#include "sqlite_relational_utils.h"
#include "sqlite_utils.h"
#include "table_info.h"
#include "tracker_table.h"
#include "virtual_cloud_data_translate.h"

using namespace testing::ext;
using namespace DistributedDB;
using namespace DistributedDBUnitTest;

namespace {
    constexpr const char *CREATE_TABLE_SQL =
        "CREATE TABLE IF NOT EXISTS worker1(" \
        "id INT PRIMARY KEY,"
        "name TEXT," \
        "height REAL ," \
        "married BOOLEAN ," \
        "photo BLOB," \
        "asset BLOB," \
        "assets BLOB);";
    const Asset g_localAsset = {
        .version = 1, .name = "Phone", .assetId = "", .subpath = "/local/sync", .uri = "/local/sync",
        .modifyTime = "123456", .createTime = "", .size = "256", .hash = "ASE"
    };
    std::string g_testDir;
    std::string g_dbDir;
    sqlite3 *g_db = nullptr;

    RelationalSchemaObject BuildLocalSchemaFromDb(sqlite3 *db, const std::string &tableName)
    {
        TableInfo tableInfo;
        EXPECT_EQ(SQLiteUtils::AnalysisSchema(db, tableName, tableInfo), E_OK);
        RelationalSchemaObject schema;
        schema.AddRelationalTable(tableInfo);
        return schema;
    }

    sqlite3 *OpenDbToRegisterLogCallback()
    {
        sqlite3 *logDb = nullptr;
        OpenDbProperties properties;
        properties.uri = g_dbDir + "logcallback.db";
        properties.createIfNecessary = true;
        EXPECT_EQ(SQLiteUtils::OpenDatabase(properties, logDb), E_OK);
        return logDb;
    }

    int PrepareCloudLogTableForTrigger(sqlite3 *db, const std::string &tableName, TableInfo &outInfo)
    {
        std::string createSql = "CREATE TABLE IF NOT EXISTS " + tableName + "(id TEXT PRIMARY KEY, name TEXT);";
        int errCode = SQLiteUtils::ExecuteRawSQL(db, createSql);
        if (errCode == E_OK) {
            errCode = SQLiteUtils::AnalysisSchema(db, tableName, outInfo);
        }
        if (errCode == E_OK) {
            TableSchema cloudSchema;
            cloudSchema.name = tableName;
            cloudSchema.fields = {{"id", TYPE_INDEX<std::string>, true, true, true},
                {"name", TYPE_INDEX<std::string>}};
            outInfo.SetCloudTable(cloudSchema);
            errCode = SQLiteUtils::RegisterCalcHash(db);
        }
        if (errCode == E_OK) {
            errCode = SQLiteUtils::RegisterGetRawSysTime(db);
        }
        if (errCode == E_OK) {
            errCode = SQLiteUtils::RegisterCloudDataChangeObserver(db);
        }
        if (errCode == E_OK) {
            errCode = SQLiteRelationalUtils::CreateRelationalMetaTable(db);
        }
        if (errCode == E_OK) {
            errCode = SQLiteRelationalUtils::InitCursorToMeta(db, false, tableName);
        }
        if (errCode == E_OK) {
            errCode = SQLiteUtils::ExecuteRawSQL(db,
                "INSERT OR REPLACE INTO naturalbase_rdb_aux_metadata VALUES('log_trigger_switch', 'true');");
        }
        return errCode;
    }

    bool CheckTriggerExistInSqliteMaster(sqlite3 *db, const std::string &triggerName)
    {
        sqlite3_stmt *stmt = nullptr;
        if (SQLiteUtils::GetStatement(db, "SELECT COUNT(1) FROM sqlite_master WHERE type='trigger' AND name='" +
            triggerName + "';", stmt) != E_OK) {
            return false;
        }
        bool exist = false;
        if (SQLiteUtils::StepWithRetry(stmt) == SQLiteUtils::MapSQLiteErrno(SQLITE_ROW)) {
            exist = sqlite3_column_int(stmt, 0) == 1;
        }
        int errCode = E_OK;
        SQLiteUtils::ResetStatement(stmt, true, errCode);
        return exist;
    }

class DistributedDBSqliteRelationalUtilsTest : public testing::Test {
public:
    static void SetUpTestCase(void);
    static void TearDownTestCase(void);
    void SetUp();
    void TearDown();
protected:
    void CreateUserDBAndTable();
    void PrepareStatement(const std::string &sql, sqlite3_stmt *&statement, bool hasCloudDataTranslate);
    std::shared_ptr<VirtualCloudDataTranslate> virtualCloudDataTranslate_ = nullptr;
};

void DistributedDBSqliteRelationalUtilsTest::SetUpTestCase(void)
{
    DistributedDBToolsUnitTest::TestDirInit(g_testDir);
    LOGI("The test db is:%s", g_testDir.c_str());
    g_dbDir = g_testDir + "/";
}

void DistributedDBSqliteRelationalUtilsTest::TearDownTestCase(void)
{
}

void DistributedDBSqliteRelationalUtilsTest::SetUp()
{
    DistributedDBToolsUnitTest::PrintTestCaseInfo();
    g_db = RelationalTestUtils::CreateDataBase(g_dbDir + "test.db");
    CreateUserDBAndTable();
}

void DistributedDBSqliteRelationalUtilsTest::TearDown()
{
    sqlite3_close_v2(g_db);
    g_db = nullptr;
    if (DistributedDBToolsUnitTest::RemoveTestDbFiles(g_testDir) != 0) {
        LOGE("rm test db files error.");
    }
}

void DistributedDBSqliteRelationalUtilsTest::CreateUserDBAndTable()
{
    ASSERT_EQ(RelationalTestUtils::ExecSql(g_db, "PRAGMA journal_mode=WAL;"), SQLITE_OK);
    ASSERT_EQ(RelationalTestUtils::ExecSql(g_db, CREATE_TABLE_SQL), SQLITE_OK);
}

void DistributedDBSqliteRelationalUtilsTest::PrepareStatement(const std::string &sql, sqlite3_stmt *&statement,
    bool hasCloudDataTranslate)
{
    ASSERT_EQ(SQLiteUtils::GetStatement(g_db, sql, statement), E_OK);
    VBucket data;
    data.insert_or_assign("id", 1L);
    data.insert_or_assign("name", "lihua");
    data.insert_or_assign("height", 166.0); // 166.0 is random double value
    data.insert_or_assign("married", true);
    std::vector<uint8_t> photo(1, 'v');
    data.insert_or_assign("photo", photo);
    data.insert_or_assign("asset", g_localAsset);
    Assets assets = { g_localAsset };
    data.insert_or_assign("assets", assets);
    EXPECT_EQ(SQLiteRelationalUtils::BindStatementByType(statement, 1, data["id"]), E_OK); // 1 is id cid
    EXPECT_EQ(SQLiteRelationalUtils::BindStatementByType(statement, 2, data["name"]), E_OK); // 2 is name cid
    EXPECT_EQ(SQLiteRelationalUtils::BindStatementByType(statement, 3, data["height"]), E_OK); // 3 is height cid
    EXPECT_EQ(SQLiteRelationalUtils::BindStatementByType(statement, 4, data["married"]), E_OK); // 4 is married cid
    EXPECT_EQ(SQLiteRelationalUtils::BindStatementByType(statement, 5, data["photo"]), E_OK); // 5 is photo cid
    if (hasCloudDataTranslate) {
        EXPECT_EQ(SQLiteRelationalUtils::BindStatementByType(statement, 6, data["asset"]), E_OK); // 6 is asset cid
        EXPECT_EQ(SQLiteRelationalUtils::BindStatementByType(statement, 7, data["assets"]), E_OK); // 7 is assets cid
    } else {
        RuntimeConfig::SetCloudTranslate(nullptr);
        EXPECT_EQ(SQLiteRelationalUtils::BindStatementByType(statement, 6, data["asset"]), -E_NOT_INIT); // 6 is asset
        EXPECT_EQ(SQLiteRelationalUtils::BindStatementByType(statement, 7, data["assets"]), -E_NOT_INIT); // 7 is assets
    }
}

/**
 * @tc.name: SqliteRelationalUtilsTest001
 * @tc.desc: Test interfaces when statement is nullptr
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: chenchaohao
 */
HWTEST_F(DistributedDBSqliteRelationalUtilsTest, SqliteRelationalUtilsTest001, TestSize.Level0)
{
    /**
     * @tc.steps:step1. statement is nullptr
     * @tc.expected: step1. return OK
     */
    sqlite3_stmt *statement = nullptr;

    /**
     * @tc.steps:step2. test interface
     * @tc.expected: step2. return OK
     */
    DataValue dataValue;
    EXPECT_EQ(SQLiteRelationalUtils::GetDataValueByType(statement, 0, dataValue), -E_INVALID_ARGS);
    Type typeValue;
    EXPECT_EQ(SQLiteRelationalUtils::GetCloudValueByType(statement, TYPE_INDEX<Nil>, 0, typeValue), -E_INVALID_ARGS);
    EXPECT_EQ(SQLiteUtils::StepNext(statement, false), -E_INVALID_ARGS);
    std::string tableName = "worker1";
    EXPECT_NE(SQLiteRelationalUtils::SelectServerObserver(g_db, tableName, false), E_OK);

    /**
     * @tc.steps:step3. close db and test interface
     * @tc.expected: step3. return OK
     */
    sqlite3_close_v2(g_db);
    g_db = nullptr;
    std::string fileName = "";
    EXPECT_FALSE(SQLiteRelationalUtils::GetDbFileName(g_db, fileName));
    EXPECT_EQ(SQLiteRelationalUtils::SelectServerObserver(g_db, tableName, false), -E_INVALID_ARGS);
    std::vector<std::string> devices = {"dev1"};
    int64_t changedRows;
    EXPECT_EQ(SQLiteRelationalUtils::DeleteDistributedExceptDeviceTable(g_db, tableName, devices, changedRows),
        -E_INVALID_DB);
    EXPECT_EQ(SQLiteRelationalUtils::DeleteDistributedExceptDeviceTableLog(g_db, tableName, devices), -E_INVALID_DB);
    EXPECT_EQ(SQLiteRelationalUtils::UpdateTrackerTableSyncDelete(g_db, tableName, devices), -E_INVALID_DB);
    devices = {};
    EXPECT_EQ(SQLiteRelationalUtils::DeleteDistributedExceptDeviceTable(g_db, tableName, devices, changedRows),
        -E_INVALID_ARGS);
    EXPECT_EQ(SQLiteRelationalUtils::DeleteDistributedExceptDeviceTableLog(g_db, tableName, devices), -E_INVALID_ARGS);
    EXPECT_EQ(SQLiteRelationalUtils::UpdateTrackerTableSyncDelete(g_db, tableName, devices), -E_INVALID_ARGS);
}

/**
 * @tc.name: SqliteRelationalUtilsTest002
 * @tc.desc: Test BindStatementByType if dataTranselate is nullptr
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: chenchaohao
 */
HWTEST_F(DistributedDBSqliteRelationalUtilsTest, SqliteRelationalUtilsTest002, TestSize.Level0)
{
    /**
     * @tc.steps:step1. prepare sql and bind statement
     * @tc.expected: step1. return OK
     */
    std::string sql = "INSERT OR REPLACE INTO worker1(id, name, height, married, photo, asset, assets)" \
        "VALUES (?,?,?,?,?,?,?);";
    sqlite3_stmt *statement = nullptr;
    PrepareStatement(sql, statement, false);
    int errCode = E_OK;
    SQLiteUtils::ResetStatement(statement, true, errCode);
    ASSERT_EQ(statement, nullptr);
}

/**
 * @tc.name: SqliteRelationalUtilsTest003
 * @tc.desc: Test GetSelectVBucket
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: chenchaohao
 */
HWTEST_F(DistributedDBSqliteRelationalUtilsTest, SqliteRelationalUtilsTest003, TestSize.Level0)
{
    /**
     * @tc.steps:step1. set CloudDataTranslate
     * @tc.expected: step1. return OK
     */
    virtualCloudDataTranslate_ = std::make_shared<VirtualCloudDataTranslate>();
    RuntimeConfig::SetCloudTranslate(virtualCloudDataTranslate_);

    /**
     * @tc.steps:step2. insert data
     * @tc.expected: step2. return OK
     */
    std::string sql = "INSERT OR REPLACE INTO worker1(id, name, height, married, photo, asset, assets)" \
        "VALUES (?,?,?,?,?,?,?);";
    sqlite3_stmt *statement = nullptr;
    PrepareStatement(sql, statement, true);
    EXPECT_EQ(SQLiteUtils::StepWithRetry(statement), SQLiteUtils::MapSQLiteErrno(SQLITE_DONE));
    int errCode = E_OK;
    SQLiteUtils::ResetStatement(statement, true, errCode);
    ASSERT_EQ(statement, nullptr);

    /**
     * @tc.steps:step3. test GetSelectVBucket
     * @tc.expected: step3. return OK
     */
    VBucket data;
    ASSERT_EQ(SQLiteRelationalUtils::GetSelectVBucket(statement, data), -E_INVALID_ARGS);
    sql = "SELECT id, name, height, married, photo, asset, assets from worker1;";
    ASSERT_EQ(SQLiteUtils::GetStatement(g_db, sql, statement), E_OK);
    EXPECT_EQ(SQLiteRelationalUtils::GetSelectVBucket(statement, data), E_OK);
    SQLiteUtils::ResetStatement(statement, true, errCode);
    ASSERT_EQ(statement, nullptr);
}

/**
 * @tc.name: SqliteRelationalUtilsTest004
 * @tc.desc: Test SqliteStepReturningValues returns error when GetTypeValByStatement fails
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: xfz
 */
HWTEST_F(DistributedDBSqliteRelationalUtilsTest, SqliteRelationalUtilsTest004, TestSize.Level1)
{
    /**
     * @tc.steps:step1. set CloudDataTranslate and insert data
     * @tc.expected: step1. return OK
     */
    virtualCloudDataTranslate_ = std::make_shared<VirtualCloudDataTranslate>();
    RuntimeConfig::SetCloudTranslate(virtualCloudDataTranslate_);
    std::string sql = "INSERT OR REPLACE INTO worker1(id, name, height, married, photo, asset, assets)" \
        "VALUES (?,?,?,?,?,?,?);";
    sqlite3_stmt *statement = nullptr;
    PrepareStatement(sql, statement, true);
    EXPECT_EQ(SQLiteUtils::StepWithRetry(statement), SQLiteUtils::MapSQLiteErrno(SQLITE_DONE));
    int errCode = E_OK;
    SQLiteUtils::ResetStatement(statement, true, errCode);
    ASSERT_EQ(statement, nullptr);

    /**
     * @tc.steps:step2. prepare a SELECT that returns only one column (id)
     * @tc.expected: step2. return OK
     */
    sql = "SELECT id from worker1;";
    ASSERT_EQ(SQLiteUtils::GetStatement(g_db, sql, statement), E_OK);

    /**
     * @tc.steps:step3. call SqliteStepReturningValues with more pkNames than result columns
     * @tc.expected: step3. return -E_INVALID_ARGS because GetTypeValByStatement fails on out-of-range index
     */
    std::vector<std::string> localPkNames = {"id", "name"};
    VBucket vBucket;
    EXPECT_EQ(SQLiteRelationalUtils::SqliteStepReturningValues(localPkNames, statement, vBucket),
        -E_INVALID_ARGS);
    SQLiteUtils::ResetStatement(statement, true, errCode);
    ASSERT_EQ(statement, nullptr);
}

/**
 * @tc.name: SqliteRelationalUtilsTest005
 * @tc.desc: Verify ConvertToField recognizes BOOLEAN type as bool and GetCloudValueByType returns bool.
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: xfz
 */
HWTEST_F(DistributedDBSqliteRelationalUtilsTest, SqliteRelationalUtilsTest005, TestSize.Level1)
{
    /**
     * @tc.steps: step1. analyze schema of worker1 which has a BOOLEAN column "married"
     * @tc.expected: step1. FieldInfo for "married" has dataType "boolean"
     */
    TableInfo tableInfo;
    ASSERT_EQ(SQLiteUtils::AnalysisSchema(g_db, "worker1", tableInfo), E_OK);
    const auto &fieldInfos = tableInfo.GetFieldInfos();
    ASSERT_GE(fieldInfos.size(), 4u); // 4 is married column index
    const auto &marriedInfo = fieldInfos[3]; // 3 is cid of married
    EXPECT_EQ(marriedInfo.GetDataType(), "boolean");

    /**
     * @tc.steps: step2. ConvertToField for married, verify type is bool
     * @tc.expected: step2. field.type == TYPE_INDEX<bool>
     */
    Field marriedField = SQLiteRelationalUtils::ConvertToField(marriedInfo);
    EXPECT_EQ(marriedField.type, TYPE_INDEX<bool>);

    /**
     * @tc.steps: step3. insert data with married=true, read back via GetCloudValueByType
     * @tc.expected: step3. value holds bool, not int64_t
     */
    std::string sql = "INSERT INTO worker1(id, married) VALUES (1, 1);";
    ASSERT_EQ(RelationalTestUtils::ExecSql(g_db, sql), SQLITE_OK);
    sql = "SELECT married FROM worker1 WHERE id = 1;";
    sqlite3_stmt *stmt = nullptr;
    ASSERT_EQ(SQLiteUtils::GetStatement(g_db, sql, stmt), E_OK);
    ASSERT_EQ(SQLiteUtils::StepWithRetry(stmt), SQLiteUtils::MapSQLiteErrno(SQLITE_ROW));
    Type value;
    EXPECT_EQ(SQLiteRelationalUtils::GetCloudValueByType(stmt, marriedField.type, 0, value), E_OK);
    EXPECT_EQ(value.index(), TYPE_INDEX<bool>);
    EXPECT_EQ(std::get<bool>(value), true);
    int errCode = E_OK;
    SQLiteUtils::ResetStatement(stmt, true, errCode);
}

/**
 * @tc.name: SqliteRelationalUtilsTest006
 * @tc.desc: Test CheckFieldsExistInLocalTable returns error when vBucket has field not in local table
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: xfz
 */
HWTEST_F(DistributedDBSqliteRelationalUtilsTest, SqliteRelationalUtilsTest006, TestSize.Level0)
{
    auto localSchema = BuildLocalSchemaFromDb(g_db, "worker1");
    std::vector<Field> fields = {
        {"id", TYPE_INDEX<int64_t>},
        {"NotExistField", TYPE_INDEX<std::string>}
    };
    EXPECT_EQ(SQLiteRelationalUtils::CheckFieldsExistInLocalTable(fields, localSchema, "worker1"),
        -E_TABLE_FIELD_MISMATCH);

    std::vector<Field> validFields = {{"id", TYPE_INDEX<int64_t>}, {"name", TYPE_INDEX<std::string>}};
    EXPECT_EQ(SQLiteRelationalUtils::CheckFieldsExistInLocalTable(validFields, localSchema, "worker1"), E_OK);
}

/**
  * @tc.name: UpdateNullCursor001
  * @tc.desc: Test SQLiteRelationalUtils::UpdateNullCursor returns E_OK and makes no changes when
  *           the log table has no rows with cursor IS NULL AND data_key != -1 (early-return path).
  * @tc.type: FUNC
  * @tc.require:
  * @tc.author: zqq
  */
HWTEST_F(DistributedDBSqliteRelationalUtilsTest, UpdateNullCursor001, TestSize.Level0)
{
    const std::string tableName = "test_upd_null_cur_1";
    const std::string logTable = DBCommon::GetLogTableName(tableName);
    /**
     * @tc.steps: step1. Create the meta table and the log table; init cursor in meta.
     * @tc.expected: step1. Both tables created and meta cursor row exists.
     */
    ASSERT_EQ(SQLiteRelationalUtils::CreateRelationalMetaTable(g_db), E_OK);
    std::string createLogSql = "CREATE TABLE IF NOT EXISTS " + logTable +
        "(data_key INT NOT NULL, cursor INT DEFAULT 0, hash_key BLOB NOT NULL);";
    ASSERT_EQ(SQLiteUtils::ExecuteRawSQL(g_db, createLogSql), E_OK);
    ASSERT_EQ(SQLiteRelationalUtils::InitCursorToMeta(g_db, false, tableName), E_OK);
    /**
     * @tc.steps: step2. Insert log rows that do NOT match the null-cursor condition
     *           (cursor IS NOT NULL OR data_key == -1).
     * @tc.expected: step2. Rows inserted; count of null-cursor rows is 0.
     */
    ASSERT_EQ(SQLiteUtils::ExecuteRawSQL(g_db,
        "INSERT INTO " + logTable + "(data_key, cursor, hash_key) VALUES (1, 100, x'11');"), E_OK);
    ASSERT_EQ(SQLiteUtils::ExecuteRawSQL(g_db,
        "INSERT INTO " + logTable + "(data_key, cursor, hash_key) VALUES (-1, NULL, x'22');"), E_OK);
    std::pair<int, bool> checkResult = SQLiteRelationalUtils::ExecuteCheckSql(g_db,
        "SELECT COUNT(1) FROM " + logTable + " WHERE cursor IS NULL AND data_key != -1");
    ASSERT_EQ(checkResult.first, E_OK);
    EXPECT_FALSE(checkResult.second);
    /**
     * @tc.steps: step3. Call UpdateNullCursor; expect early return E_OK with no rows refreshed.
     * @tc.expected: step3. Returns E_OK and no log row's cursor changed.
     */
    EXPECT_EQ(SQLiteRelationalUtils::UpdateNullCursor(g_db, tableName), E_OK);
    int64_t nullCnt = -1;
    ASSERT_EQ(SQLiteUtils::GetCountBySql(g_db,
        "SELECT COUNT(1) FROM " + logTable + " WHERE cursor IS NULL AND data_key != -1", nullCnt), E_OK);
    EXPECT_EQ(nullCnt, 0);
    /**
     * @tc.steps: step4. Verify the non-null cursor row was not touched.
     * @tc.expected: step4. Row with data_key=1 still has cursor=100.
     */
    int64_t preservedCursorCnt = 0;
    ASSERT_EQ(SQLiteUtils::GetCountBySql(g_db,
        "SELECT COUNT(1) FROM " + logTable + " WHERE data_key=1 AND cursor=100", preservedCursorCnt), E_OK);
    EXPECT_EQ(preservedCursorCnt, 1);
}

/**
  * @tc.name: UpdateNullCursor002
  * @tc.desc: Test SQLiteRelationalUtils::UpdateNullCursor refreshes log rows whose cursor IS NULL
  *           and data_key != -1, and bumps the meta cursor by the number of refreshed rows.
  * @tc.type: FUNC
  * @tc.require:
  * @tc.author: zqq
  */
HWTEST_F(DistributedDBSqliteRelationalUtilsTest, UpdateNullCursor002, TestSize.Level0)
{
    const std::string tableName = "test_upd_null_cur_2";
    const std::string logTable = DBCommon::GetLogTableName(tableName);
    /**
     * @tc.steps: step1. Create meta + log tables and initialize the meta cursor to 0.
     * @tc.expected: step1. Tables created, meta cursor row exists.
     */
    ASSERT_EQ(SQLiteRelationalUtils::CreateRelationalMetaTable(g_db), E_OK);
    std::string createLogSql = "CREATE TABLE IF NOT EXISTS " + logTable +
        "(data_key INT NOT NULL, cursor INT, hash_key BLOB NOT NULL);";
    ASSERT_EQ(SQLiteUtils::ExecuteRawSQL(g_db, createLogSql), E_OK);
    ASSERT_EQ(SQLiteRelationalUtils::InitCursorToMeta(g_db, false, tableName), E_OK);
    /**
     * @tc.steps: step2. Insert 3 rows with cursor=NULL and data_key=1,2,3 plus 1 row with
     *           data_key=-1 (should be skipped) and 1 row with cursor already set.
     * @tc.expected: step2. null-cursor (qualifying) row count is 3.
     */
    ASSERT_EQ(SQLiteUtils::ExecuteRawSQL(g_db,
        "INSERT INTO " + logTable + "(data_key, cursor, hash_key) VALUES (1, NULL, x'11');"), E_OK);
    ASSERT_EQ(SQLiteUtils::ExecuteRawSQL(g_db,
        "INSERT INTO " + logTable + "(data_key, cursor, hash_key) VALUES (2, NULL, x'22');"), E_OK);
    ASSERT_EQ(SQLiteUtils::ExecuteRawSQL(g_db,
        "INSERT INTO " + logTable + "(data_key, cursor, hash_key) VALUES (3, NULL, x'33');"), E_OK);
    ASSERT_EQ(SQLiteUtils::ExecuteRawSQL(g_db,
        "INSERT INTO " + logTable + "(data_key, cursor, hash_key) VALUES (-1, NULL, x'44');"), E_OK);
    ASSERT_EQ(SQLiteUtils::ExecuteRawSQL(g_db,
        "INSERT INTO " + logTable + "(data_key, cursor, hash_key) VALUES (4, 100, x'55');"), E_OK);
    std::pair<int, bool> checkResult = SQLiteRelationalUtils::ExecuteCheckSql(g_db,
        "SELECT COUNT(1) FROM " + logTable + " WHERE cursor IS NULL AND data_key != -1");
    ASSERT_EQ(checkResult.first, E_OK);
    ASSERT_TRUE(checkResult.second);
    /**
     * @tc.steps: step3. Call UpdateNullCursor; expect the 3 qualifying rows to be refreshed.
     * @tc.expected: step3. Returns E_OK; null-cursor qualifying count drops to 0.
     */
    EXPECT_EQ(SQLiteRelationalUtils::UpdateNullCursor(g_db, tableName), E_OK);
    int64_t nullCnt = -1;
    ASSERT_EQ(SQLiteUtils::GetCountBySql(g_db,
        "SELECT COUNT(1) FROM " + logTable + " WHERE cursor IS NULL AND data_key != -1", nullCnt), E_OK);
    EXPECT_EQ(nullCnt, 0);
    /**
     * @tc.steps: step4. Verify the refreshed cursors are positive integers (1,2,3 in rowid order
     *           since meta cursor started at 0) and the previously-set cursor is unchanged.
     * @tc.expected: step4. Qualifying rows have cursor IN (1,2,3); row data_key=4 still has cursor=100;
     *               row data_key=-1 still has cursor=NULL.
     */
    int64_t refreshedCnt = 0;
    ASSERT_EQ(SQLiteUtils::GetCountBySql(g_db,
        "SELECT COUNT(1) FROM " + logTable + " WHERE data_key IN (1,2,3) AND cursor > 0", refreshedCnt), E_OK);
    EXPECT_EQ(refreshedCnt, 3);
    int64_t preservedCnt = 0;
    ASSERT_EQ(SQLiteUtils::GetCountBySql(g_db,
        "SELECT COUNT(1) FROM " + logTable + " WHERE data_key=4 AND cursor=100", preservedCnt), E_OK);
    EXPECT_EQ(preservedCnt, 1);
    int64_t skippedCnt = 0;
    ASSERT_EQ(SQLiteUtils::GetCountBySql(g_db,
        "SELECT COUNT(1) FROM " + logTable + " WHERE data_key=-1 AND cursor IS NULL", skippedCnt), E_OK);
    EXPECT_EQ(skippedCnt, 1);
}

/**
  * @tc.name: TrackerTableCheckNullCursorLog001
  * @tc.desc: Test TrackerTable::CheckNullCursorLog leaves existNullCursorLog=false (default) and
  *           IsNeedRepair() returns false when the log table has no null-cursor qualifying rows.
  * @tc.type: FUNC
  * @tc.require:
  * @tc.author: zqq
  */
HWTEST_F(DistributedDBSqliteRelationalUtilsTest, TrackerTableCheckNullCursorLog001, TestSize.Level0)
{
    const std::string tableName = "test_check_null_log_1";
    const std::string logTable = DBCommon::GetLogTableName(tableName);
    /**
     * @tc.steps: step1. Create the log table with rows that do NOT match the null-cursor condition.
     * @tc.expected: step1. Log table created with non-matching rows.
     */
    std::string createLogSql = "CREATE TABLE IF NOT EXISTS " + logTable +
        "(data_key INT NOT NULL, cursor INT, hash_key BLOB NOT NULL);";
    ASSERT_EQ(SQLiteUtils::ExecuteRawSQL(g_db, createLogSql), E_OK);
    ASSERT_EQ(SQLiteUtils::ExecuteRawSQL(g_db,
        "INSERT INTO " + logTable + "(data_key, cursor, hash_key) VALUES (1, 100, x'11');"), E_OK);
    ASSERT_EQ(SQLiteUtils::ExecuteRawSQL(g_db,
        "INSERT INTO " + logTable + "(data_key, cursor, hash_key) VALUES (-1, NULL, x'22');"), E_OK);
    /**
     * @tc.steps: step2. Call CheckNullCursorLog on a TrackerTable bound to tableName.
     * @tc.expected: step2. existNullCursorLog stays false; IsNeedRepair() returns false.
     */
    TrackerTable trackerTable;
    trackerTable.SetTableName(tableName);
    trackerTable.CheckNullCursorLog(g_db);
    EXPECT_FALSE(trackerTable.IsNeedRepair());
}

/**
  * @tc.name: TrackerTableCheckNullCursorLog002
  * @tc.desc: Test TrackerTable::CheckNullCursorLog sets existNullCursorLog=true and IsNeedRepair()
  *           returns true when the log table has rows with cursor IS NULL AND data_key != -1.
  * @tc.type: FUNC
  * @tc.require:
  * @tc.author: zqq
  */
HWTEST_F(DistributedDBSqliteRelationalUtilsTest, TrackerTableCheckNullCursorLog002, TestSize.Level0)
{
    const std::string tableName = "test_check_null_log_2";
    const std::string logTable = DBCommon::GetLogTableName(tableName);
    /**
     * @tc.steps: step1. Create the log table with at least one matching row (cursor NULL, data_key != -1).
     * @tc.expected: step1. Log table created with a qualifying row.
     */
    std::string createLogSql = "CREATE TABLE IF NOT EXISTS " + logTable +
        "(data_key INT NOT NULL, cursor INT, hash_key BLOB NOT NULL);";
    ASSERT_EQ(SQLiteUtils::ExecuteRawSQL(g_db, createLogSql), E_OK);
    ASSERT_EQ(SQLiteUtils::ExecuteRawSQL(g_db,
        "INSERT INTO " + logTable + "(data_key, cursor, hash_key) VALUES (1, NULL, x'11');"), E_OK);
    ASSERT_EQ(SQLiteUtils::ExecuteRawSQL(g_db,
        "INSERT INTO " + logTable + "(data_key, cursor, hash_key) VALUES (2, 50, x'22');"), E_OK);
    /**
     * @tc.steps: step2. Call CheckNullCursorLog on a TrackerTable bound to tableName.
     * @tc.expected: step2. IsNeedRepair() returns true (existNullCursorLog was set).
     */
    TrackerTable trackerTable;
    trackerTable.SetTableName(tableName);
    trackerTable.CheckNullCursorLog(g_db);
    EXPECT_TRUE(trackerTable.IsNeedRepair());
}

/**
  * @tc.name: TrackerTableCheckMissingCursor001
  * @tc.desc: Test TrackerTable::CheckMissingCursor leaves missingCursor=false (default) and
  *           IsNeedRepair() returns false when the cursor row exists in the meta table.
  * @tc.type: FUNC
  * @tc.require:
  * @tc.author: zqq
  */
HWTEST_F(DistributedDBSqliteRelationalUtilsTest, TrackerTableCheckMissingCursor001, TestSize.Level0)
{
    const std::string tableName = "test_check_miss_cur_1";
    /**
     * @tc.steps: step1. Create meta table and initialize the cursor row for tableName.
     * @tc.expected: step1. Meta table created; cursor row exists.
     */
    ASSERT_EQ(SQLiteRelationalUtils::CreateRelationalMetaTable(g_db), E_OK);
    ASSERT_EQ(SQLiteRelationalUtils::InitCursorToMeta(g_db, false, tableName), E_OK);
    /**
     * @tc.steps: step2. Call CheckMissingCursor on a TrackerTable bound to tableName.
     * @tc.expected: step2. missingCursor stays false; IsNeedRepair() returns false.
     */
    TrackerTable trackerTable;
    trackerTable.SetTableName(tableName);
    trackerTable.CheckMissingCursor(g_db, false);
    EXPECT_FALSE(trackerTable.IsNeedRepair());
}

/**
  * @tc.name: TrackerTableCheckMissingCursor002
  * @tc.desc: Test TrackerTable::CheckMissingCursor sets missingCursor=true and IsNeedRepair()
  *           returns true when the cursor row is absent from the meta table.
  * @tc.type: FUNC
  * @tc.require:
  * @tc.author: zqq
  */
HWTEST_F(DistributedDBSqliteRelationalUtilsTest, TrackerTableCheckMissingCursor002, TestSize.Level0)
{
    const std::string tableName = "test_check_miss_cur_2";
    /**
     * @tc.steps: step1. Create the meta table but DO NOT initialize the cursor row for tableName.
     * @tc.expected: step1. Meta table created; cursor row absent.
     */
    ASSERT_EQ(SQLiteRelationalUtils::CreateRelationalMetaTable(g_db), E_OK);
    /**
     * @tc.steps: step2. Call CheckMissingCursor on a TrackerTable bound to tableName.
     * @tc.expected: step2. missingCursor is set; IsNeedRepair() returns true.
     */
    TrackerTable trackerTable;
    trackerTable.SetTableName(tableName);
    trackerTable.CheckMissingCursor(g_db, false);
    EXPECT_TRUE(trackerTable.IsNeedRepair());
}

/**
  * @tc.name: UpdateNullCursor003
  * @tc.desc: Test SQLiteRelationalUtils::UpdateNullCursor returns an error when GetCountBySql fails
  *           (log table does not exist). Covers the early error-return branch of UpdateNullCursor.
  * @tc.type: FUNC
  * @tc.require:
  * @tc.author: zqq
  */
HWTEST_F(DistributedDBSqliteRelationalUtilsTest, UpdateNullCursor003, TestSize.Level0)
{
    const std::string tableName = "test_upd_null_cur_err";
    // Deliberately do NOT create the log table; GetCountBySql should fail.
    /**
     * @tc.steps: step1. Call UpdateNullCursor without creating the log table.
     * @tc.expected: step1. Returns a non-E_OK error (GetCountBySql fails on missing table).
     */
    int errCode = SQLiteRelationalUtils::UpdateNullCursor(g_db, tableName);
    EXPECT_NE(errCode, E_OK);
}

/**
  * @tc.name: UpdateNullCursor004
  * @tc.desc: Test SQLiteRelationalUtils::UpdateNullCursor returns an error when the log table UPDATE
  *           fails because the metadata table (referenced by GetSelectIncCursorSql subquery) does not
  *           exist. Covers the ExecuteRawSQL(updateSQL) error branch.
  * @tc.type: FUNC
  * @tc.require:
  * @tc.author: zqq
  */
HWTEST_F(DistributedDBSqliteRelationalUtilsTest, UpdateNullCursor004, TestSize.Level0)
{
    const std::string tableName = "test_upd_null_cur_upd_err";
    const std::string logTable = DBCommon::GetLogTableName(tableName);
    /**
     * @tc.steps: step1. Create the log table with null-cursor rows but do NOT create the metadata
     *           table. The countSql (log table only) should succeed; the updateSQL contains a
     *           subquery (SELECT value FROM metadata ...) that will fail.
     * @tc.expected: step1. Returns a non-E_OK error from ExecuteRawSQL(updateSQL).
     */
    std::string createLogSql = "CREATE TABLE IF NOT EXISTS " + logTable +
        "(data_key INT NOT NULL, cursor INT, hash_key BLOB NOT NULL);";
    ASSERT_EQ(SQLiteUtils::ExecuteRawSQL(g_db, createLogSql), E_OK);
    ASSERT_EQ(SQLiteUtils::ExecuteRawSQL(g_db,
        "INSERT INTO " + logTable + "(data_key, cursor, hash_key) VALUES (1, NULL, x'11');"), E_OK);
    ASSERT_EQ(SQLiteUtils::ExecuteRawSQL(g_db,
        "INSERT INTO " + logTable + "(data_key, cursor, hash_key) VALUES (2, NULL, x'22');"), E_OK);
    // Verify null count is positive so the function reaches the updateSQL step.
    std::pair<int, bool> checkResult = SQLiteRelationalUtils::ExecuteCheckSql(g_db,
        "SELECT COUNT(1) FROM " + logTable + " WHERE cursor IS NULL AND data_key != -1");
    ASSERT_EQ(checkResult.first, E_OK);
    ASSERT_TRUE(checkResult.second);
    /**
     * @tc.steps: step2. Call UpdateNullCursor; the updateSQL subquery references the metadata table
     *           which does not exist, so ExecuteRawSQL should fail.
     * @tc.expected: step2. Returns a non-E_OK error.
     */
    int errCode = SQLiteRelationalUtils::UpdateNullCursor(g_db, tableName);
    EXPECT_NE(errCode, E_OK);
}

/**
  * @tc.name: TrackerTableCheckNullCursorLog003
  * @tc.desc: Test TrackerTable::CheckNullCursorLog leaves existNullCursorLog=false when the log
  *           table does not exist (ExecuteCheckSql returns error → .second is false). Covers the
  *           ExecuteCheckSql error sub-branch that also falls into the !second early-return path.
  * @tc.type: FUNC
  * @tc.require:
  * @tc.author: zqq
  */
HWTEST_F(DistributedDBSqliteRelationalUtilsTest, TrackerTableCheckNullCursorLog003, TestSize.Level0)
{
    const std::string tableName = "test_check_null_log_3";
    // Deliberately do NOT create the log table; ExecuteCheckSql should return {error, false}.
    /**
     * @tc.steps: step1. Call CheckNullCursorLog without creating the log table.
     * @tc.expected: step1. existNullCursorLog stays false; IsNeedRepair() returns false.
     */
    TrackerTable trackerTable;
    trackerTable.SetTableName(tableName);
    trackerTable.CheckNullCursorLog(g_db);
    EXPECT_FALSE(trackerTable.IsNeedRepair());
}

/**
  * @tc.name: TrackerTableCheckMissingCursor003
  * @tc.desc: Test TrackerTable::CheckMissingCursor leaves missingCursor=false when GetKvData returns
  *           a non-NOT_FOUND error (metadata table does not exist → prepare fails). Covers the
  *           errCode != E_OK && errCode != -E_NOT_FOUND warning-log branch.
  * @tc.type: FUNC
  * @tc.require:
  * @tc.author: zqq
  */
HWTEST_F(DistributedDBSqliteRelationalUtilsTest, TrackerTableCheckMissingCursor003, TestSize.Level0)
{
    const std::string tableName = "test_check_miss_cur_3";
    // Deliberately do NOT create the metadata table; GetKvData should return a non-NOT_FOUND error.
    /**
     * @tc.steps: step1. Call CheckMissingCursor without creating the metadata table.
     * @tc.expected: step1. missingCursor stays false; IsNeedRepair() returns false.
     */
    TrackerTable trackerTable;
    trackerTable.SetTableName(tableName);
    trackerTable.CheckMissingCursor(g_db, false);
    EXPECT_FALSE(trackerTable.IsNeedRepair());
}

/**
  * @tc.name: TrackerTableRepair001
  * @tc.desc: Test TrackerTable::Repair does not invoke the repair callback when IsNeedRepair() is
  *           false (no repair flags set). Covers the !IsNeedRepair() early-return branch.
  * @tc.type: FUNC
  * @tc.require:
  * @tc.author: zqq
  */
HWTEST_F(DistributedDBSqliteRelationalUtilsTest, TrackerTableRepair001, TestSize.Level0)
{
    /**
     * @tc.steps: step1. Create a TrackerTable with no repair checks performed (all flags default
     *           false). Call Repair with a callback that sets a flag if invoked.
     * @tc.expected: step1. IsNeedRepair() is false; callback is NOT invoked.
     */
    TrackerTable trackerTable;
    trackerTable.SetTableName("test_repair_no_need");
    EXPECT_FALSE(trackerTable.IsNeedRepair());
    bool callbackInvoked = false;
    trackerTable.Repair([&callbackInvoked](const TrackerTable::RepairInfo &,
        const std::string &, const std::set<std::string> &) {
        callbackInvoked = true;
    });
    EXPECT_FALSE(callbackInvoked);
}

/**
  * @tc.name: TrackerTableRepair002
  * @tc.desc: Test TrackerTable::Repair invokes the callback with missingCursor=true when
  *           CheckMissingCursor found a missing cursor in meta. Covers the Repair callback
  *           invocation path with the new missingCursor flag.
  * @tc.type: FUNC
  * @tc.require:
  * @tc.author: zqq
  */
HWTEST_F(DistributedDBSqliteRelationalUtilsTest, TrackerTableRepair002, TestSize.Level0)
{
    const std::string tableName = "test_repair_miss_cur";
    /**
     * @tc.steps: step1. Create the metadata table but do NOT init the cursor row, then call
     *           CheckMissingCursor to set missingCursor=true.
     * @tc.expected: step1. IsNeedRepair() returns true after the check.
     */
    ASSERT_EQ(SQLiteRelationalUtils::CreateRelationalMetaTable(g_db), E_OK);
    TrackerTable trackerTable;
    trackerTable.SetTableName(tableName);
    trackerTable.CheckMissingCursor(g_db, false);
    EXPECT_TRUE(trackerTable.IsNeedRepair());
    /**
     * @tc.steps: step2. Call Repair with a callback that captures the RepairInfo.
     * @tc.expected: step2. Callback IS invoked; captured RepairInfo.missingCursor is true.
     */
    bool callbackInvoked = false;
    bool capturedMissingCursor = false;
    std::string capturedTableName;
    trackerTable.Repair([&](const TrackerTable::RepairInfo &repairInfo,
        const std::string &tblName, const std::set<std::string> &) {
        callbackInvoked = true;
        capturedMissingCursor = repairInfo.missingCursor;
        capturedTableName = tblName;
    });
    EXPECT_TRUE(callbackInvoked);
    EXPECT_TRUE(capturedMissingCursor);
    EXPECT_EQ(capturedTableName, tableName);
}

/**
  * @tc.name: TrackerTableRepair003
  * @tc.desc: Test TrackerTable::Repair invokes the callback with existNullCursorLog=true when
  *           CheckNullCursorLog found null-cursor log rows. Covers the Repair callback invocation
  *           path with the new existNullCursorLog flag.
  * @tc.type: FUNC
  * @tc.require:
  * @tc.author: zqq
  */
HWTEST_F(DistributedDBSqliteRelationalUtilsTest, TrackerTableRepair003, TestSize.Level0)
{
    const std::string tableName = "test_repair_null_log";
    const std::string logTable = DBCommon::GetLogTableName(tableName);
    /**
     * @tc.steps: step1. Create the log table with a null-cursor qualifying row, then call
     *           CheckNullCursorLog to set existNullCursorLog=true.
     * @tc.expected: step1. IsNeedRepair() returns true after the check.
     */
    std::string createLogSql = "CREATE TABLE IF NOT EXISTS " + logTable +
        "(data_key INT NOT NULL, cursor INT, hash_key BLOB NOT NULL);";
    ASSERT_EQ(SQLiteUtils::ExecuteRawSQL(g_db, createLogSql), E_OK);
    ASSERT_EQ(SQLiteUtils::ExecuteRawSQL(g_db,
        "INSERT INTO " + logTable + "(data_key, cursor, hash_key) VALUES (1, NULL, x'11');"), E_OK);
    TrackerTable trackerTable;
    trackerTable.SetTableName(tableName);
    trackerTable.CheckNullCursorLog(g_db);
    EXPECT_TRUE(trackerTable.IsNeedRepair());
    /**
     * @tc.steps: step2. Call Repair with a callback that captures the RepairInfo.
     * @tc.expected: step2. Callback IS invoked; captured RepairInfo.existNullCursorLog is true.
     */
    bool callbackInvoked = false;
    bool capturedExistNullCursorLog = false;
    trackerTable.Repair([&](const TrackerTable::RepairInfo &repairInfo,
        const std::string &, const std::set<std::string> &) {
        callbackInvoked = true;
        capturedExistNullCursorLog = repairInfo.existNullCursorLog;
    });
    EXPECT_TRUE(callbackInvoked);
    EXPECT_TRUE(capturedExistNullCursorLog);
}

/**
 * @tc.name: SqliteRelationalUtilsTest007
 * @tc.desc: Test CheckTableSyncPoliciesValid rejects policies whose table is missing or whose field
 *           does not exist in the table (engine layer validation).
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: zqq
 */
HWTEST_F(DistributedDBSqliteRelationalUtilsTest, SqliteRelationalUtilsTest007, TestSize.Level0)
{
    RelationalSchemaObject schemaObj;
    DistributedSchema schema;
    std::map<std::string, TableInfo, CaseInsensitiveComparator> emptyCache;
    TableSyncPolicy policy;
    policy.tableName = "worker1";
    FieldSyncPolicy fieldPolicy;
    fieldPolicy.colName = "name";

    /**
     * @tc.steps: step1. Policy references a table which is neither in cache nor in DB.
     * @tc.expected: step1. Return -E_SCHEMA_MISMATCH.
     */
    TableSyncPolicy notExistTablePolicy;
    notExistTablePolicy.tableName = "NotExistTable";
    notExistTablePolicy.fieldSyncPolicies.push_back(fieldPolicy);
    schema.tableSyncPolicies.push_back(notExistTablePolicy);
    EXPECT_EQ(SQLiteRelationalUtils::CheckTableSyncPoliciesValid(schemaObj, schema, g_db, emptyCache),
        -E_SCHEMA_MISMATCH);
    schema.tableSyncPolicies.clear();

    /**
     * @tc.steps: step2. Policy table exists in DB (cache miss, analyze from DB) but field not exist.
     * @tc.expected: step2. Return -E_SCHEMA_MISMATCH.
     */
    FieldSyncPolicy notExistFieldPolicy;
    notExistFieldPolicy.colName = "NotExistField";
    policy.fieldSyncPolicies.push_back(notExistFieldPolicy);
    schema.tableSyncPolicies.push_back(policy);
    EXPECT_EQ(SQLiteRelationalUtils::CheckTableSyncPoliciesValid(schemaObj, schema, g_db, emptyCache),
        -E_SCHEMA_MISMATCH);
}

/**
 * @tc.name: SqliteRelationalUtilsTest010
 * @tc.desc: Test CheckTableSyncPoliciesValid rejects p2p sync field and accepts valid policy through
 *           both cache miss (table analyzed from DB) and cache hit paths.
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: zqq
 */
HWTEST_F(DistributedDBSqliteRelationalUtilsTest, SqliteRelationalUtilsTest010, TestSize.Level0)
{
    DistributedTable distTable;
    distTable.tableName = "worker1";
    DistributedField syncField;
    syncField.colName = "name";
    syncField.isP2pSync = true;
    distTable.fields.push_back(syncField);
    RelationalSchemaObject schemaObj;
    DistributedSchema objSchema;
    objSchema.tables.push_back(distTable);
    schemaObj.SetDistributedSchema(objSchema);
    DistributedSchema schema;
    TableSyncPolicy policy;
    policy.tableName = "worker1";
    FieldSyncPolicy fieldPolicy;
    fieldPolicy.colName = "name";
    policy.fieldSyncPolicies.push_back(fieldPolicy);
    schema.tableSyncPolicies.push_back(policy);
    std::map<std::string, TableInfo, CaseInsensitiveComparator> emptyCache;

    /**
     * @tc.steps: step1. Policy field exists in table but is a p2p sync field in schemaObj.
     * @tc.expected: step1. Return -E_SCHEMA_MISMATCH.
     */
    EXPECT_EQ(SQLiteRelationalUtils::CheckTableSyncPoliciesValid(schemaObj, schema, g_db, emptyCache),
        -E_SCHEMA_MISMATCH);

    /**
     * @tc.steps: step2. Valid policy on non-sync field, cache miss path (table analyzed from DB).
     * @tc.expected: step2. Return -E_SCHEMA_MISMATCH.
     */
    syncField.isP2pSync = false;
    DistributedSchema validObjSchema;
    validObjSchema.tables.push_back(distTable);
    RelationalSchemaObject validSchemaObj;
    validSchemaObj.SetDistributedSchema(validObjSchema);
    EXPECT_EQ(SQLiteRelationalUtils::CheckTableSyncPoliciesValid(validSchemaObj, schema, g_db, emptyCache),
        -E_SCHEMA_MISMATCH);

    /**
     * @tc.steps: step3. Valid policy, cache hit path (table taken from tableInfoCache).
     * @tc.expected: step3. Return -E_SCHEMA_MISMATCH.
     */
    TableInfo workerInfo;
    ASSERT_EQ(SQLiteUtils::AnalysisSchema(g_db, "worker1", workerInfo), E_OK);
    std::map<std::string, TableInfo, CaseInsensitiveComparator> cache;
    cache["worker1"] = workerInfo;
    EXPECT_EQ(SQLiteRelationalUtils::CheckTableSyncPoliciesValid(validSchemaObj, schema, g_db, cache),
        -E_SCHEMA_MISMATCH);
}

/**
 * @tc.name: SqliteRelationalUtilsTest008
 * @tc.desc: Test UpdateConflictColumn/BindConflictFields error branches: no-dup-check-column early
 *           return, missing gid and empty gid.
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: zqq
 */
HWTEST_F(DistributedDBSqliteRelationalUtilsTest, SqliteRelationalUtilsTest008, TestSize.Level0)
{
    const std::string tableName = "book1";
    ASSERT_EQ(SQLiteUtils::ExecuteRawSQL(g_db, "CREATE TABLE IF NOT EXISTS book1(id INT PRIMARY KEY,"
        "name TEXT);"), E_OK);

    /**
     * @tc.steps: step1. Schema without dupCheckCol field, early return without touching DB.
     * @tc.expected: step1. Return E_OK.
     */
    TableSchema noDupSchema;
    noDupSchema.name = tableName;
    noDupSchema.fields = {{"id", TYPE_INDEX<int64_t>}, {"name", TYPE_INDEX<std::string>}};
    VBucket vBucket;
    EXPECT_EQ(SQLiteRelationalUtils::UpdateConflictColumn(g_db, vBucket, noDupSchema,
        SQLiteRelationalUtils::BindConflictFields), E_OK);

    /**
     * @tc.steps: step2. Schema with dupCheckCol field but vBucket has no gid.
     * @tc.expected: step2. Return -E_NOT_FOUND.
     */
    TableSchema bookSchema;
    bookSchema.name = tableName;
    bookSchema.fields = {{"id", TYPE_INDEX<int64_t>},
        {"name", TYPE_INDEX<std::string>, false, true, true}}; // name is dup check column
    EXPECT_EQ(SQLiteRelationalUtils::UpdateConflictColumn(g_db, vBucket, bookSchema,
        SQLiteRelationalUtils::BindConflictFields), -E_NOT_FOUND);

    /**
     * @tc.steps: step3. vBucket carries an empty gid string.
     * @tc.expected: step3. Return -E_CLOUD_ERROR.
     */
    vBucket.insert_or_assign(CloudDbConstant::GID_FIELD, std::string(""));
    EXPECT_EQ(SQLiteRelationalUtils::UpdateConflictColumn(g_db, vBucket, bookSchema,
        SQLiteRelationalUtils::BindConflictFields), -E_CLOUD_ERROR);
}

/**
 * @tc.name: SqliteRelationalUtilsTest012
 * @tc.desc: Test UpdateConflictColumn updates the local dup-check column value by cloud gid.
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: zqq
 */
HWTEST_F(DistributedDBSqliteRelationalUtilsTest, SqliteRelationalUtilsTest012, TestSize.Level0)
{
    const std::string tableName = "book1";
    const std::string logTable = DBCommon::GetLogTableName(tableName);
    ASSERT_EQ(SQLiteUtils::ExecuteRawSQL(g_db, "CREATE TABLE IF NOT EXISTS book1(id INT PRIMARY KEY,"
        "name TEXT);"), E_OK);
    TableSchema bookSchema;
    bookSchema.name = tableName;
    bookSchema.fields = {{"id", TYPE_INDEX<int64_t>},
        {"name", TYPE_INDEX<std::string>, false, true, true}}; // name is dup check column

    /**
     * @tc.steps: step1. Prepare log entry with gid and local row, then update conflict column.
     * @tc.expected: step1. Return E_OK and local column is updated by gid.
     */
    ASSERT_EQ(SQLiteUtils::ExecuteRawSQL(g_db, "INSERT INTO book1(id, name) VALUES (1, 'oldName');"), E_OK);
    ASSERT_EQ(SQLiteUtils::ExecuteRawSQL(g_db, "CREATE TABLE IF NOT EXISTS " + logTable +
        "(data_key INT NOT NULL, cloud_gid TEXT);"), E_OK);
    ASSERT_EQ(SQLiteUtils::ExecuteRawSQL(g_db, "INSERT INTO " + logTable +
        "(data_key, cloud_gid) VALUES (1, 'gid1');"), E_OK);
    VBucket vBucket;
    vBucket.insert_or_assign(CloudDbConstant::GID_FIELD, std::string("gid1"));
    vBucket.insert_or_assign("name", std::string("newName"));
    EXPECT_EQ(SQLiteRelationalUtils::UpdateConflictColumn(g_db, vBucket, bookSchema,
        SQLiteRelationalUtils::BindConflictFields), E_OK);
    sqlite3_stmt *queryStmt = nullptr;
    ASSERT_EQ(SQLiteUtils::GetStatement(g_db, "SELECT name FROM book1 WHERE id = 1;", queryStmt), E_OK);
    ASSERT_EQ(SQLiteUtils::StepWithRetry(queryStmt), SQLiteUtils::MapSQLiteErrno(SQLITE_ROW));
    EXPECT_EQ(std::string(reinterpret_cast<const char *>(sqlite3_column_text(queryStmt, 0))), "newName");
    int errCode = E_OK;
    SQLiteUtils::ResetStatement(queryStmt, true, errCode);
}

/**
 * @tc.name: SqliteRelationalUtilsTest009
 * @tc.desc: Test BindConflictFields returns error for missing non-nullable field, and
 *           GetLocalPkByStatement extracts local primary key values into DataInfoWithLog.
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: zqq
 */
HWTEST_F(DistributedDBSqliteRelationalUtilsTest, SqliteRelationalUtilsTest009, TestSize.Level0)
{
    /**
     * @tc.steps: step1. Call BindConflictFields with a non-nullable field absent from vBucket.
     * @tc.expected: step1. Return -E_CLOUD_ERROR.
     */
    std::vector<Field> fields = {{"name", TYPE_INDEX<std::string>, false, false, true}};
    sqlite3_stmt *stmt = nullptr;
    ASSERT_EQ(SQLiteUtils::GetStatement(g_db, "INSERT INTO worker1(id, name) VALUES (?, ?);", stmt), E_OK);
    VBucket emptyBucket;
    EXPECT_EQ(SQLiteRelationalUtils::BindConflictFields(emptyBucket, fields, stmt, 0), -E_CLOUD_ERROR);
    int errCode = E_OK;
    SQLiteUtils::ResetStatement(stmt, true, errCode);

    /**
     * @tc.steps: step1.1. Call BindConflictFields with a nullable field absent from vBucket.
     * @tc.expected: step1.1. Return E_OK (binds null for the nullable field).
     */
    std::vector<Field> nullableFields = {{"name", TYPE_INDEX<std::string>, false, true, true}};
    ASSERT_EQ(SQLiteUtils::GetStatement(g_db, "INSERT INTO worker1(id, name) VALUES (?, ?);", stmt), E_OK);
    EXPECT_EQ(SQLiteRelationalUtils::BindConflictFields(emptyBucket, nullableFields, stmt, 0), E_OK);
    SQLiteUtils::ResetStatement(stmt, true, errCode);

    /**
     * @tc.steps: step2. Insert a row into worker1 and select its primary key via GetLocalPkByStatement.
     * @tc.expected: step2. Return E_OK and dupLocalPkValues contains the pk column value.
     */
    ASSERT_EQ(SQLiteUtils::ExecuteRawSQL(g_db, "INSERT INTO worker1(id, name) VALUES (1, 'lihua');"), E_OK);
    sqlite3_stmt *pkStmt = nullptr;
    ASSERT_EQ(SQLiteUtils::GetStatement(g_db, "SELECT id FROM worker1 WHERE id = 1;", pkStmt), E_OK);
    ASSERT_EQ(SQLiteUtils::StepWithRetry(pkStmt), SQLiteUtils::MapSQLiteErrno(SQLITE_ROW));
    DataInfoWithLog dataInfo;
    int stmtIndex = 0;
    EXPECT_EQ(SQLiteRelationalUtils::GetLocalPkByStatement(pkStmt, {"id"}, stmtIndex, dataInfo), E_OK);
    EXPECT_EQ(stmtIndex, 1); // 1 means one pk column consumed
    ASSERT_NE(dataInfo.dupLocalPkValues.find("id"), dataInfo.dupLocalPkValues.end());
    EXPECT_EQ(std::get<int64_t>(dataInfo.dupLocalPkValues["id"]), 1L);
    SQLiteUtils::ResetStatement(pkStmt, true, errCode);
}

/**
 * @tc.name: SqliteLogCallbackTest001
 * @tc.desc: Test SQLite global log callback updates lastErrorMsg for CONSTRAINT/SCHEMA/CANTOPEN and
 *           early-returns (without updating) for anonymized ERROR and skipped PRAGMA messages.
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: zqq
 */
HWTEST_F(DistributedDBSqliteRelationalUtilsTest, SqliteLogCallbackTest001, TestSize.Level1)
{
    /**
     * @tc.steps: step1. Open an extra database so the global sqlite log callback is installed via
     *           sqlite3_config (process-global, guarded by g_configLog, idempotent).
     * @tc.expected: step1. OpenDatabase succeeds and the callback is registered.
     */
    sqlite3 *logDb = OpenDbToRegisterLogCallback();
    ASSERT_NE(logDb, nullptr);

    /**
     * @tc.steps: step2. Log SQLITE_CONSTRAINT message (LOGD branch, no SqlAnonymous).
     * @tc.expected: step2. lastErrorMsg is updated to "constraint failed".
     */
    sqlite3_log(SQLITE_CONSTRAINT, "PRIMARY KEY must be unique");
    EXPECT_EQ(SQLiteUtils::GetLastErrorMsg(), std::string("constraint failed"));

    /**
     * @tc.steps: step3. Log SQLITE_ERROR syntax message (LOGE branch with SqlAnonymous: keywords are
     *           kept, identifiers/digits are anonymized).
     * @tc.expected: step3. Early return without updating lastErrorMsg.
     */
    sqlite3_log(SQLITE_ERROR, "near \"SELEC\": syntax error in table student_t123456");
    EXPECT_EQ(SQLiteUtils::GetLastErrorMsg(), std::string("constraint failed"));

    /**
     * @tc.steps: step4. Log the known noisy PRAGMA user_version syntax message.
     * @tc.expected: step4. IsNeedSkipLog filters it out, lastErrorMsg keeps unchanged.
     */
    sqlite3_log(SQLITE_ERROR, "\"?\": syntax error in \"PRAGMA user_version=?\"");
    EXPECT_EQ(SQLiteUtils::GetLastErrorMsg(), std::string("constraint failed"));

    /**
     * @tc.steps: step5. Log SQLITE_SCHEMA message (LOGD branch).
     * @tc.expected: step5. lastErrorMsg is updated to "database schema has changed".
     */
    sqlite3_log(SQLITE_SCHEMA, "database schema has changed on table student");
    EXPECT_EQ(SQLiteUtils::GetLastErrorMsg(), std::string("database schema has changed"));

    /**
     * @tc.steps: step6. Log SQLITE_CANTOPEN message with file path (LOGI branch with SqlAnonymous).
     * @tc.expected: step6. lastErrorMsg is updated to "unable to open database file".
     */
    sqlite3_log(SQLITE_CANTOPEN, "cannot open file /data/app/el2/100/base/xyz_store.db");
    EXPECT_EQ(SQLiteUtils::GetLastErrorMsg(), std::string("unable to open database file"));
    sqlite3_close_v2(logDb);
}

/**
 * @tc.name: SqliteLogCallbackTest002
 * @tc.desc: Test SQLite global log callback covers IOERR with non-printable bytes, WARNING digit
 *           anonymization, AUTOINDEX, OK and WARNING_DUMP branches.
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: zqq
 */
HWTEST_F(DistributedDBSqliteRelationalUtilsTest, SqliteLogCallbackTest002, TestSize.Level1)
{
    /**
     * @tc.steps: step1. Ensure the global sqlite log callback is registered.
     * @tc.expected: step1. OpenDatabase succeeds.
     */
    sqlite3 *logDb = OpenDbToRegisterLogCallback();
    ASSERT_NE(logDb, nullptr);

    /**
     * @tc.steps: step2. Log SQLITE_IOERR message containing non-printable bytes (ByteAnonymous mask).
     * @tc.expected: step2. lastErrorMsg is updated to "disk I/O error".
     */
    sqlite3_log(SQLITE_IOERR, "io error \x01\x80\xff on file main_1234.db");
    EXPECT_EQ(SQLiteUtils::GetLastErrorMsg(), std::string("disk I/O error"));

    /**
     * @tc.steps: step3. Log SQLITE_WARNING message mixing long hex-digits, short digits and words
     *           (LOGI branch with AnonymousDigits different tails).
     * @tc.expected: step3. lastErrorMsg is updated to sqlite3_errstr(SQLITE_WARNING).
     */
    sqlite3_log(SQLITE_WARNING, "wal 1234567890abcdef id 123456 ver abc");
    EXPECT_EQ(SQLiteUtils::GetLastErrorMsg(), sqlite3_errstr(SQLITE_WARNING));

    /**
     * @tc.steps: step4. Log SQLITE_WARNING_AUTOINDEX message (LOGD verbose branch).
     * @tc.expected: step4. lastErrorMsg equals sqlite3_errstr(SQLITE_WARNING_AUTOINDEX).
     */
    sqlite3_log(SQLITE_WARNING_AUTOINDEX, "automatic index on student");
    EXPECT_EQ(SQLiteUtils::GetLastErrorMsg(), sqlite3_errstr(SQLITE_WARNING_AUTOINDEX));

    /**
     * @tc.steps: step5. Log SQLITE_OK message (errType == 0 branch).
     * @tc.expected: step5. lastErrorMsg is updated to "not an error".
     */
    sqlite3_log(SQLITE_OK, "recovered 20 frames from file wal2.db");
    EXPECT_EQ(SQLiteUtils::GetLastErrorMsg(), std::string("not an error"));

    /**
     * @tc.steps: step6. Log SQLITE_WARNING_DUMP (warning with dump flag, not treated as plain warning).
     * @tc.expected: step6. LOGE branch early return, lastErrorMsg keeps unchanged.
     */
    sqlite3_log(SQLITE_WARNING | (2 << 8), "wal dump info with id 123456789");
    EXPECT_EQ(SQLiteUtils::GetLastErrorMsg(), std::string("not an error"));
    sqlite3_close_v2(logDb);
}

/**
 * @tc.name: SqliteRelationalUtilsTest011
 * @tc.desc: Test PutVBucketByType converts blob to Asset with cloud translate, including
 *           no-translate error and invalid asset status error.
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: zqq
 */
HWTEST_F(DistributedDBSqliteRelationalUtilsTest, SqliteRelationalUtilsTest011, TestSize.Level1)
{
    Field assetField = {"asset", TYPE_INDEX<Asset>};
    Asset validAsset = {.version = 1, .name = "Phone", .assetId = "a1", .uri = "/local/sync",
        .modifyTime = "123", .size = "256", .hash = "ASE"};

    /**
     * @tc.steps: step1. Call PutVBucketByType for an Asset field without cloud translate.
     * @tc.expected: step1. Return -E_NOT_INIT and nothing is inserted.
     */
    RuntimeConfig::SetCloudTranslate(nullptr);
    VBucket noTranslateBucket;
    Type blobValue = Bytes{'v', 'a', 'l'};
    EXPECT_EQ(SQLiteRelationalUtils::PutVBucketByType(noTranslateBucket, assetField, blobValue), -E_NOT_INIT);
    EXPECT_TRUE(noTranslateBucket.empty());

    /**
     * @tc.steps: step2. Set cloud translate and convert a valid Asset blob.
     * @tc.expected: step2. Return E_OK and vBucket holds the Asset with fields kept.
     */
    virtualCloudDataTranslate_ = std::make_shared<VirtualCloudDataTranslate>();
    RuntimeConfig::SetCloudTranslate(virtualCloudDataTranslate_);
    VBucket assetBucket;
    Type assetBlob = Bytes(virtualCloudDataTranslate_->AssetToBlob(validAsset));
    EXPECT_EQ(SQLiteRelationalUtils::PutVBucketByType(assetBucket, assetField, assetBlob), E_OK);
    ASSERT_NE(assetBucket.find("asset"), assetBucket.end());
    EXPECT_EQ(assetBucket["asset"].index(), TYPE_INDEX<Asset>);
    EXPECT_EQ(std::get<Asset>(assetBucket["asset"]).name, "Phone");
    EXPECT_EQ(std::get<Asset>(assetBucket["asset"]).assetId, "a1");

    /**
     * @tc.steps: step3. Convert an Asset blob with raw status greater than TO_DOWNLOAD.
     * @tc.expected: step3. Return -E_CLOUD_ERROR and nothing is inserted.
     */
    Asset invalidAsset = validAsset;
    invalidAsset.status = static_cast<uint32_t>(AssetStatus::TO_DOWNLOAD) + 1;
    VBucket invalidBucket;
    Type invalidBlob = Bytes(virtualCloudDataTranslate_->AssetToBlob(invalidAsset));
    EXPECT_EQ(SQLiteRelationalUtils::PutVBucketByType(invalidBucket, assetField, invalidBlob), -E_CLOUD_ERROR);
    EXPECT_TRUE(invalidBucket.empty());
}

/**
 * @tc.name: SqliteRelationalUtilsTest013
 * @tc.desc: Test PutVBucketByType converts blob to Assets with cloud translate and passes through
 *           non-Bytes cloud values as-is.
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: zqq
 */
HWTEST_F(DistributedDBSqliteRelationalUtilsTest, SqliteRelationalUtilsTest013, TestSize.Level1)
{
    Field assetsField = {"assets", TYPE_INDEX<Assets>};
    Asset validAsset = {.version = 1, .name = "Phone", .assetId = "a1", .uri = "/local/sync",
        .modifyTime = "123", .size = "256", .hash = "ASE"};
    virtualCloudDataTranslate_ = std::make_shared<VirtualCloudDataTranslate>();
    RuntimeConfig::SetCloudTranslate(virtualCloudDataTranslate_);

    /**
     * @tc.steps: step1. Convert an Assets blob with two different-named assets.
     * @tc.expected: step1. Return E_OK and vBucket holds the Assets with size kept.
     */
    Asset secondAsset = validAsset;
    secondAsset.name = "Card";
    secondAsset.assetId = "a2";
    Assets validAssets = {validAsset, secondAsset};
    VBucket assetsBucket;
    Type assetsBlob = Bytes(virtualCloudDataTranslate_->AssetsToBlob(validAssets));
    EXPECT_EQ(SQLiteRelationalUtils::PutVBucketByType(assetsBucket, assetsField, assetsBlob), E_OK);
    ASSERT_NE(assetsBucket.find("assets"), assetsBucket.end());
    EXPECT_EQ(assetsBucket["assets"].index(), TYPE_INDEX<Assets>);
    EXPECT_EQ(std::get<Assets>(assetsBucket["assets"]).size(), 2u); // 2 is assets element num

    /**
     * @tc.steps: step2. Call PutVBucketByType with a non-Bytes cloud value for an Asset field.
     * @tc.expected: step2. Return E_OK and the original value is inserted as-is.
     */
    Field assetField = {"asset", TYPE_INDEX<Asset>};
    VBucket passthroughBucket;
    Type plainValue = 1L;
    EXPECT_EQ(SQLiteRelationalUtils::PutVBucketByType(passthroughBucket, assetField, plainValue), E_OK);
    ASSERT_NE(passthroughBucket.find("asset"), passthroughBucket.end());
    EXPECT_EQ(passthroughBucket["asset"].index(), TYPE_INDEX<int64_t>);
}

/**
 * @tc.name: CloudLogTableManagerUpdateNullTrigger001
 * @tc.desc: Test CloudSyncLogTableManager creates the ON_UPDATE_NULL trigger for a table with a
 *           dup-check primary key.
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: zqq
 */
HWTEST_F(DistributedDBSqliteRelationalUtilsTest, CloudLogTableManagerUpdateNullTrigger001, TestSize.Level0)
{
    const std::string tableName = "student_null_pk";
    TableInfo tableInfo;
    ASSERT_EQ(PrepareCloudLogTableForTrigger(g_db, tableName, tableInfo), E_OK);

    /**
     * @tc.steps: step1. Create the log table and all log triggers.
     * @tc.expected: step1. Both manager calls return E_OK.
     */
    CloudSyncLogTableManager logTableManager;
    ASSERT_EQ(logTableManager.CreateRelationalLogTable(g_db, tableInfo), E_OK);
    ASSERT_EQ(logTableManager.AddRelationalLogTableTrigger(g_db, tableInfo, "identity"), E_OK);

    /**
     * @tc.steps: step2. Check the ON_UPDATE_NULL trigger is created for the table.
     * @tc.expected: step2. sqlite_master contains trigger naturalbase_rdb_<table>_ON_UPDATE_NULL.
     */
    EXPECT_TRUE(CheckTriggerExistInSqliteMaster(g_db, "naturalbase_rdb_" + tableName + "_ON_UPDATE_NULL"));
}

/**
 * @tc.name: CloudLogTableManagerUpdateNullTrigger002
 * @tc.desc: Test the ON_UPDATE_NULL trigger marks synced log records as deleted/inconsistent and
 *           physically removes non-synced ones when the primary key is updated to NULL.
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: zqq
 */
HWTEST_F(DistributedDBSqliteRelationalUtilsTest, CloudLogTableManagerUpdateNullTrigger002, TestSize.Level0)
{
    const std::string tableName = "student_null_pk";
    const std::string logTable = DBCommon::GetLogTableName(tableName);
    TableInfo tableInfo;
    ASSERT_EQ(PrepareCloudLogTableForTrigger(g_db, tableName, tableInfo), E_OK);
    CloudSyncLogTableManager logTableManager;
    ASSERT_EQ(logTableManager.CreateRelationalLogTable(g_db, tableInfo), E_OK);
    ASSERT_EQ(logTableManager.AddRelationalLogTableTrigger(g_db, tableInfo, "identity"), E_OK);

    /**
     * @tc.steps: step1. Insert two rows, mark the first log record as synced (cloud_gid set), keep the
     *           second non-synced, then update both primary keys to NULL.
     * @tc.expected: step1. Updates succeed and only the ON_UPDATE_NULL trigger fires.
     */
    ASSERT_EQ(SQLiteUtils::ExecuteRawSQL(g_db, "INSERT INTO " + tableName +
        "(id, name) VALUES ('1', 'a');"), E_OK);
    ASSERT_EQ(SQLiteUtils::ExecuteRawSQL(g_db, "INSERT INTO " + tableName +
        "(id, name) VALUES ('2', 'b');"), E_OK);
    ASSERT_EQ(SQLiteUtils::ExecuteRawSQL(g_db, "UPDATE " + logTable +
        " SET cloud_gid='gid' WHERE data_key=(SELECT _rowid_ FROM " + tableName + " WHERE id='1');"), E_OK);
    ASSERT_EQ(SQLiteUtils::ExecuteRawSQL(g_db, "UPDATE " + tableName + " SET id = NULL WHERE id = '1';"), E_OK);
    ASSERT_EQ(SQLiteUtils::ExecuteRawSQL(g_db, "UPDATE " + tableName + " SET id = NULL WHERE id = '2';"), E_OK);

    /**
     * @tc.steps: step2. Check the synced log record is marked deleted and cloud-inconsistent while the
     *           non-synced one is physically removed.
     * @tc.expected: step2. data_key is -1 with FLAG_DELETE|FLAG_DEVICE_CLOUD_INCONSISTENCY, and only
     *           one log record remains.
     */
    sqlite3_stmt *stmt = nullptr;
    ASSERT_EQ(SQLiteUtils::GetStatement(g_db, "SELECT data_key, flag FROM " + logTable +
        " WHERE cloud_gid='gid';", stmt), E_OK);
    ASSERT_EQ(SQLiteUtils::StepWithRetry(stmt), SQLiteUtils::MapSQLiteErrno(SQLITE_ROW));
    EXPECT_EQ(sqlite3_column_int64(stmt, 0), -1);
    uint64_t expectedFlag = static_cast<uint64_t>(LogInfoFlag::FLAG_DELETE) |
        static_cast<uint64_t>(LogInfoFlag::FLAG_DEVICE_CLOUD_INCONSISTENCY);
    EXPECT_EQ(static_cast<uint64_t>(sqlite3_column_int64(stmt, 1)), expectedFlag);
    int errCode = E_OK;
    SQLiteUtils::ResetStatement(stmt, true, errCode);
    ASSERT_EQ(SQLiteUtils::GetStatement(g_db, "SELECT COUNT(1) FROM " + logTable + ";", stmt), E_OK);
    ASSERT_EQ(SQLiteUtils::StepWithRetry(stmt), SQLiteUtils::MapSQLiteErrno(SQLITE_ROW));
    EXPECT_EQ(sqlite3_column_int(stmt, 0), 1); // 1 means only the synced record remains
    SQLiteUtils::ResetStatement(stmt, true, errCode);
}

/**
 * @tc.name: CloudLogTableManagerUpdateNullTrigger003
 * @tc.desc: Test no ON_UPDATE_NULL trigger is created for a table without primary key.
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: zqq
 */
HWTEST_F(DistributedDBSqliteRelationalUtilsTest, CloudLogTableManagerUpdateNullTrigger003, TestSize.Level0)
{
    const std::string noPkTable = "student_no_pk";
    ASSERT_EQ(SQLiteUtils::ExecuteRawSQL(g_db, "CREATE TABLE IF NOT EXISTS " + noPkTable +
        "(id TEXT, name TEXT);"), E_OK);
    TableInfo noPkInfo;
    ASSERT_EQ(SQLiteUtils::AnalysisSchema(g_db, noPkTable, noPkInfo), E_OK);

    /**
     * @tc.steps: step1. Create the log table and triggers for the no-primary-key table.
     * @tc.expected: step1. No ON_UPDATE_NULL trigger is created.
     */
    CloudSyncLogTableManager logTableManager;
    ASSERT_EQ(logTableManager.CreateRelationalLogTable(g_db, noPkInfo), E_OK);
    ASSERT_EQ(logTableManager.AddRelationalLogTableTrigger(g_db, noPkInfo, "identity"), E_OK);
    EXPECT_FALSE(CheckTriggerExistInSqliteMaster(g_db, "naturalbase_rdb_" + noPkTable + "_ON_UPDATE_NULL"));
}
}