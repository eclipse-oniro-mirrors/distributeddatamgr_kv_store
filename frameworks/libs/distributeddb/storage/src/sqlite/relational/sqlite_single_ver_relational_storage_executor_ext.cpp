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
#ifdef RELATIONAL_STORE
#include "sqlite_single_ver_relational_storage_executor.h"

#include "cloud/cloud_storage_utils.h"
#include "db_common.h"
#include "sqlite_relational_utils.h"
#ifdef USE_DISTRIBUTEDDB_CLOUD
#include "data_donation_sql_generator.h"
#include "data_donation_utils.h"
#endif
namespace DistributedDB {
#ifdef USE_DISTRIBUTEDDB_CLOUD
namespace {
void FillMissingKeyOutFields(DdData &dataRow, const std::vector<DataDonationSchema::DdKeyOut> &keyOut)
{
    for (const auto &key : keyOut) {
        std::string fieldName = DataDonationUtils::GetFieldName(key.item.table, key.item.field);
        if (dataRow.data.find(fieldName) == dataRow.data.end()) {
            dataRow.data.insert_or_assign(fieldName, Nil{});
        }
    }
}
} // namespace

int SQLiteSingleVerRelationalStorageExecutor::QuerySubscribeOutputWithCursor(
    const DataDonationSchema::DdRelationsPath &path,
    const std::vector<std::pair<std::string, int64_t>> &inputCursorValues,
    const std::vector<std::pair<std::string, int64_t>> &inputMaxRowids,
    GetAllQueryResult &result)
{
    std::string mainTable = DataDonationSqlGenerator::BuildFromTableName(path);
    std::vector<std::string> tableNames = DataDonationSqlGenerator::GetJoinedTableNames(path);

    if (!SQLiteRelationalUtils::GetDbFileName(dbHandle_, result.dbPath)) {
        LOGE("[QuerySubscribeOutputWithCursor] Get db path failed");
        return -E_INVALID_DB;
    }

    result.mainTable = mainTable;
    result.maxRowids = inputMaxRowids;

    std::string sql;
    int errCode = GetQuerySubscribeSql(path, inputCursorValues, inputMaxRowids, sql);
    if (errCode != E_OK) {
        LOGE("[QuerySubscribeOutputWithCursor] GetQuerySubscribeSql failed: %d", errCode);
        return errCode;
    }

    SqlCondition condition;
    condition.sql = sql;
    errCode = ExecuteSql(condition, result.dataOut);
    if (errCode != E_OK) {
        LOGE("[QuerySubscribeOutputWithCursor] ExecuteSql failed: %d", errCode);
        return errCode;
    }

    result.cursorValues.clear();
    ExtractAndRemoveRowid(tableNames, result.dataOut, result.cursorValues);

    for (auto &bucket : result.dataOut) {
        bucket.insert_or_assign(CloudDbConstant::SUB_DATA_OP_TYPE,
            static_cast<int64_t>(SubDataOpType::OP_INSERT));
    }

    if (!result.cursorValues.empty()) {
        // Use the last actually-read rowid of the main table as the session cursor (query progress)
        result.sessionCursor = static_cast<uint64_t>(result.cursorValues[0].second);
    } else if (!result.maxRowids.empty()) {
        // Fallback to main table maxRowid when no data is read, indicates the session has covered the upper bound
        result.sessionCursor = static_cast<uint64_t>(result.maxRowids[0].second);
    }

    if (result.dataOut.size() < CloudDbConstant::SUBSCRIBE_QUERY_LIMIT_GET_ALL) {
        return -E_SUBSCRIBE_QUERY_END;
    }
    return E_OK;
}

void SQLiteSingleVerRelationalStorageExecutor::ExtractAndRemoveRowid(const std::vector<std::string> &tableNames,
    std::vector<VBucket> &dataOut, std::vector<std::pair<std::string, int64_t>> &cursorValues) const
{
    if (dataOut.empty()) {
        return;
    }

    const VBucket &lastRow = dataOut.back();
    for (const auto &tableName : tableNames) {
        std::string rowidKey = DataDonationUtils::GetFieldName(tableName, DBConstant::SQLITE_INNER_ROWID);
        auto it = lastRow.find(rowidKey);
        if (it != lastRow.end()) {
            if (it->second.index() == TYPE_INDEX<int64_t>) {
                cursorValues.emplace_back(tableName, std::get<int64_t>(it->second));
            } else {
                cursorValues.emplace_back(tableName, -1);
            }
        } else {
            cursorValues.emplace_back(tableName, -1);
        }
    }

    for (auto &bucket : dataOut) {
        for (const auto &tableName : tableNames) {
            std::string rowidKey = DataDonationUtils::GetFieldName(tableName, DBConstant::SQLITE_INNER_ROWID);
            bucket.erase(rowidKey);
        }
    }
}

int SQLiteSingleVerRelationalStorageExecutor::QuerySubscribeOutput(DataDonationSchema &schema,
    std::vector<DdData> &dataOut)
{
    std::unordered_map<std::string, std::string> sqls;
    std::unordered_map<std::string, BinlogChangedData> changedDatas;
    int errCode = DataDonationUtils::GenerateQuerySql(dbHandle_, schema, changedDatas, sqls);
    if (errCode != E_OK && errCode != -E_SUBSCRIBE_QUERY_END) {
        LOGE("[QuerySubscribeOutput] GenerateQuerySql failed: %d", errCode);
        return errCode;
    }

    for (const auto &[tableName, sql] : sqls) {
        auto it = changedDatas.find(tableName);
        if (it == changedDatas.end()) {
            LOGW("[QuerySubscribeOutput] No changed data for table: %s",
                DBCommon::StringMiddleMaskingWithLen(tableName).c_str());
            continue;
        }

        std::vector<VBucket> queryResult;
        int ret = ExecuteTableQuery(sql, queryResult);
        if (ret != E_OK) {
            LOGE("[QuerySubscribeOutput] ExecuteSql failed: %d", ret);
            return ret;
        }

        std::vector<DataDonationSchema::DdKeyOut> keyOut = schema.GetKeyOut();
        std::unordered_set<std::string> matchedPks;
        for (auto& bucket : queryResult) {
            int64_t pkValue = 0;
            if (CloudStorageUtils::GetValueFromVBucket(
                DataDonationUtils::GetFieldName(it->second.tableName, it->second.pkColumn), bucket, pkValue) == E_OK) {
                matchedPks.insert(std::to_string(pkValue));
            }

            DdData dataRow(bucket);
            ret = DataDonationUtils::GetCursorByPkColumn(bucket, it->second, dataRow);
            if (ret != E_OK) {
                LOGE("[QuerySubscribeOutput] Get cursor from binlog err: %d", ret);
                return ret;
            }
            DataDonationUtils::FilterNonOutputKeys(dataRow, keyOut);
            dataOut.emplace_back(dataRow);
        }
        SupplementUnmatchedDeletedRecords(it->second, matchedPks, keyOut, dataOut);
        RecoverMainTableRecords(schema, it->second, keyOut, dataOut);
    }
    FilterEmptyData(dataOut);
    return errCode;
}

int SQLiteSingleVerRelationalStorageExecutor::ExecuteTableQuery(const std::string &sql,
    std::vector<VBucket> &queryResult)
{
    SqlCondition condition;
    condition.sql = sql;
    condition.readOnly = true;
    int errCode = ExecuteSql(condition, queryResult);
    if (errCode != E_OK) {
        LOGE("[ExecuteTableQuery] ExecuteSql failed: %d", errCode);
    }
    return errCode;
}

void SQLiteSingleVerRelationalStorageExecutor::SupplementUnmatchedDeletedRecords(
    const BinlogChangedData &changedData, const std::unordered_set<std::string> &matchedPks,
    std::vector<DataDonationSchema::DdKeyOut> keyOut, std::vector<DdData> &dataOut) const
{
    for (const auto &dataField : changedData.changedData) {
        if (dataField.field.empty()) {
            continue;
        }
        if (dataField.field.size() != dataField.opType.size() || dataField.field.size() != dataField.colType.size()) {
            LOGE("[SupplementUnmatchedDeletedRecords] Invalid field size");
            continue;
        }
        for (size_t i = 0; i < dataField.field.size(); i++) {
            std::string pkValueStr = dataField.field[i];
            int64_t opType = static_cast<int64_t>(dataField.opType[i]);
            int colType = dataField.colType[i];
            if (matchedPks.find(pkValueStr) == matchedPks.end() &&
                opType == static_cast<int64_t>(SubDataOpType::OP_DELETE) &&
                DataDonationUtils::IsTableInKeyOut(changedData.tableName, keyOut)) {
                VBucket deletedBucket;
                Type pkValue = DataDonationUtils::ConvertStrToType(pkValueStr, colType);
                deletedBucket.insert_or_assign(DataDonationUtils::GetFieldName(
                    changedData.tableName, changedData.pkColumn), pkValue);
                FillAllKeyOutPks(changedData, keyOut, deletedBucket);
                deletedBucket.insert_or_assign(CloudDbConstant::SUB_DATA_OP_TYPE, opType);
                DdData ddData(deletedBucket);
                ddData.opType = opType;
                ddData.fileIdx = dataField.binlogCursor.first;
                ddData.cursor = dataField.binlogCursor.second;
                dataOut.push_back(ddData);
            }
        }
    }
}

void SQLiteSingleVerRelationalStorageExecutor::FillAllKeyOutPks(const BinlogChangedData &changedData,
    std::vector<DataDonationSchema::DdKeyOut> keyOut, VBucket &deletedBucket) const
{
    for (const auto &key : keyOut) {
        if (changedData.tableName == key.item.table && changedData.pkColumn == key.item.field) {
            continue;
        }
        deletedBucket.insert_or_assign(DataDonationUtils::GetFieldName(
            key.item.table, key.item.field), Nil{});
    }
}

void SQLiteSingleVerRelationalStorageExecutor::RecoverMainTableRecords(DataDonationSchema &schema,
    const BinlogChangedData &changedData, const std::vector<DataDonationSchema::DdKeyOut> &keyOut,
    std::vector<DdData> &dataOut)
{
    // The keyOut table donates its own OP_DELETE records, so no main table recovery is needed.
    if (DataDonationUtils::IsTableInKeyOut(changedData.tableName, keyOut)) {
        return;
    }
    DataDonationSchema::DdRelationsPath &path = schema.GetRelationPath(changedData.tableName);
    if (path.relations.empty() || path.relations.front().key.localField.table != changedData.tableName ||
        path.relations.front().key.foreignField.table == changedData.tableName) {
        return;
    }
    std::unordered_map<std::string, std::pair<int, uint64_t>> fkCursors;
    CollectDeletedForeignValues(changedData, fkCursors);
    if (fkCursors.empty()) {
        return;
    }

    const DataDonationSchema::DdField &parentPkField = path.relations.front().key.foreignField;
    std::string sql = BuildParentRecoverSql(path.relations, keyOut, fkCursors);
    if (sql.empty()) {
        return;
    }
    std::vector<VBucket> queryResult;
    if (ExecuteTableQuery(sql, queryResult) != E_OK) {
        return;
    }
    EmitRecoveredParentRows(parentPkField, keyOut, fkCursors, queryResult, dataOut);
}

void SQLiteSingleVerRelationalStorageExecutor::CollectDeletedForeignValues(const BinlogChangedData &changedData,
    std::unordered_map<std::string, std::pair<int, uint64_t>> &fkCursors) const
{
    for (const auto &dataField : changedData.changedData) {
        // foreignValue is extracted only from binlog DELETE records of the child table.
        if (!dataField.foreignValue.empty()) {
            fkCursors.insert_or_assign(dataField.foreignValue, dataField.binlogCursor);
        }
    }
}

std::string SQLiteSingleVerRelationalStorageExecutor::BuildParentRecoverSql(
    const std::vector<DataDonationSchema::DdRelation> &relations,
    const std::vector<DataDonationSchema::DdKeyOut> &keyOut,
    const std::unordered_map<std::string, std::pair<int, uint64_t>> &fkCursors) const
{
    if (relations.empty()) {
        return "";
    }
    const DataDonationSchema::DdField &parentPkField = relations.front().key.foreignField;
    std::string parentPkKey = DataDonationUtils::GetFieldName(parentPkField.table, parentPkField.field);

    std::unordered_set<std::string> reachableTables = { parentPkField.table };
    for (size_t i = 1; i < relations.size(); i++) {
        reachableTables.insert(relations[i].key.foreignField.table);
    }
    std::string selectClause;
    std::unordered_set<std::string> selectedFields;
    for (const auto &key : keyOut) {
        if (reachableTables.find(key.item.table) == reachableTables.end()) {
            continue;
        }
        std::string fieldName = DataDonationUtils::GetFieldName(key.item.table, key.item.field);
        selectedFields.insert(fieldName);
        selectClause += fieldName + " AS [" + fieldName + "],";
    }
    if (selectClause.empty()) {
        return "";
    }
    if (selectedFields.find(parentPkKey) == selectedFields.end()) {
        selectClause += parentPkKey + " AS [" + parentPkKey + "],";
    }
    selectClause.pop_back();
    std::string fromClause = "FROM " + parentPkField.table;
    for (size_t i = 1; i < relations.size(); i++) {
        const DataDonationSchema::DdForeignKey &key = relations[i].key;
        fromClause += " LEFT JOIN " + key.foreignField.table + " ON " +
            DataDonationUtils::GetFieldName(key.localField.table, key.localField.field) + " = " +
            DataDonationUtils::GetFieldName(key.foreignField.table, key.foreignField.field);
    }
    std::string sql = "SELECT " + selectClause + " " + fromClause + " WHERE " + parentPkKey + " IN (";
    for (const auto &fkValue : fkCursors) {
        char *quotedValue = sqlite3_mprintf("%Q", fkValue.first.c_str());
        if (quotedValue == nullptr) {
            LOGW("Failed to quote foreign key value");
            continue;
        }
        sql += quotedValue;
        sql += ",";
        sqlite3_free(quotedValue);
    }
    sql.pop_back();
    sql += ");";
    return sql;
}

void SQLiteSingleVerRelationalStorageExecutor::EmitRecoveredParentRows(
    const DataDonationSchema::DdField &parentPkField, const std::vector<DataDonationSchema::DdKeyOut> &keyOut,
    const std::unordered_map<std::string, std::pair<int, uint64_t>> &fkCursors,
    std::vector<VBucket> &queryResult, std::vector<DdData> &dataOut) const
{
    std::string pkKey = DataDonationUtils::GetFieldName(parentPkField.table, parentPkField.field);
    for (auto &bucket : queryResult) {
        auto it = bucket.find(pkKey);
        if (it == bucket.end()) {
            continue;
        }
        std::string pkValueStr;
        if (it->second.index() == TYPE_INDEX<int64_t>) {
            pkValueStr = std::to_string(std::get<int64_t>(it->second));
        } else if (it->second.index() == TYPE_INDEX<std::string>) {
            pkValueStr = std::get<std::string>(it->second);
        } else {
            continue;
        }
        auto cursorIt = fkCursors.find(pkValueStr);
        if (cursorIt == fkCursors.end()) {
            continue;
        }
        DdData dataRow(bucket);
        dataRow.opType = static_cast<int16_t>(SubDataOpType::OP_UPDATE);
        dataRow.data.insert_or_assign(CloudDbConstant::SUB_DATA_OP_TYPE,
            static_cast<int64_t>(SubDataOpType::OP_UPDATE));
        dataRow.fileIdx = cursorIt->second.first;
        dataRow.cursor = cursorIt->second.second;
        DataDonationUtils::FilterNonOutputKeys(dataRow, keyOut);
        FillMissingKeyOutFields(dataRow, keyOut);
        dataOut.emplace_back(std::move(dataRow));
    }
}

int SQLiteSingleVerRelationalStorageExecutor::GetQuerySubscribeSql(const DataDonationSchema::DdRelationsPath &path,
    const std::vector<std::pair<std::string, int64_t>> &cursorValues,
    const std::vector<std::pair<std::string, int64_t>> &maxRowids, std::string &sql) const
{
    DataDonationSqlGenerator generator;
    return generator.GenerateQuerySql(path, cursorValues, maxRowids, sql);
}

int SQLiteSingleVerRelationalStorageExecutor::GetMaxRowid(const std::string &tableName, int64_t &maxRowid)
{
    std::string sql = "SELECT MAX(rowid) FROM " + tableName;
    SqlCondition condition;
    condition.sql = sql;
    condition.readOnly = true;
    std::vector<VBucket> result;
    int errCode = ExecuteSql(condition, result);
    if (errCode != E_OK) {
        LOGE("[GetMaxRowid] ExecuteSql failed: %d", errCode);
        return errCode;
    }
    if (result.empty()) {
        maxRowid = 0;
        return E_OK;
    }
    auto it = result[0].begin();
    if (it == result[0].end()) {
        maxRowid = 0;
        return E_OK;
    }
    if (it->second.index() == TYPE_INDEX<Nil>) {
        maxRowid = 0;
        return E_OK;
    }
    if (it->second.index() == TYPE_INDEX<int64_t>) {
        maxRowid = std::get<int64_t>(it->second);
    } else {
        maxRowid = 0;
    }
    return E_OK;
}

void SQLiteSingleVerRelationalStorageExecutor::FilterEmptyData(std::vector<DdData> &dataRows) const
{
    for (auto it = dataRows.begin(); it != dataRows.end();) {
        if (DataDonationUtils::IsDonationDataEmpty(it->data)) {
            it = dataRows.erase(it);
        } else {
            it++;
        }
    }
}
#endif  // USE_DISTRIBUTEDDB_CLOUD

int SQLiteSingleVerRelationalStorageExecutor::ProcessQueryResults(sqlite3_stmt *selectStmt,
    const std::vector<Field> &assetFields, const std::map<std::string, Field> &pkMap,
    DataInfoWithLog &dataInfoWithLog, VBucket &assetInfo)
{
    bool alreadyFound = false;
    int errCode = E_OK;
    do {
        errCode = SQLiteUtils::StepWithRetry(selectStmt);
        if (errCode == SQLiteUtils::MapSQLiteErrno(SQLITE_ROW)) {
            if (alreadyFound) {
                LOGE("found more than one records in log table for one primary key or gid.");
                errCode = -E_CLOUD_ERROR;
                break;
            }
            alreadyFound = true;
            int stmtIndex = 0;
            std::tie(errCode, stmtIndex) =
                GetInfoByStatement(selectStmt, assetFields, pkMap, dataInfoWithLog, assetInfo);
            if (errCode != E_OK) {
                LOGE("Get info by statement fail, %d", errCode);
                break;
            }
            errCode = SQLiteRelationalUtils::GetLocalPkByStatement(selectStmt, dataInfoWithLog.dupLocalPkNames,
                stmtIndex, dataInfoWithLog);
            if (errCode != E_OK) {
                LOGE("Get local pk by statement fail, %d", errCode);
                break;
            }
        } else if (errCode == SQLiteUtils::MapSQLiteErrno(SQLITE_DONE)) {
            errCode = alreadyFound ? E_OK : -E_NOT_FOUND;
            break;
        } else {
            LOGE("SQLite step failed when query log for cloud sync:%d", errCode);
            break;
        }
    } while (errCode == E_OK);
    return errCode;
}

std::vector<Field> SQLiteSingleVerRelationalStorageExecutor::GetUpdateFields(const VBucket &vBucket,
    const TableSchema &tableSchema) const
{
    if (putDataMode_ == PutDataMode::SYNC) {
        return SQLiteRelationalUtils::GetSaveSyncField(vBucket, tableSchema, false);
    }
    return {};
}

std::string SQLiteSingleVerRelationalStorageExecutor::GetInsertSqlForCloudSync(const std::vector<Field> &insertFields,
    const TableSchema &tableSchema, const std::vector<Field> &updateFields, bool &isUpdateField)
{
    std::string sql = "INSERT INTO " + tableSchema.name + "(";
    for (const auto &field : insertFields) {
        sql += field.colName + ",";
    }
    sql.pop_back();
    sql += ") VALUES(";
    for (size_t i = 0; i < insertFields.size(); i++) {
        sql += "?,";
    }
    sql.pop_back();
    sql += ")";
    auto tableInfo = localSchema_.GetTable(tableSchema.name);
    std::vector<std::string> localPkNames =
        SQLiteRelationalUtils::GetLocalPkNames(tableInfo);
    if (!updateFields.empty()) {
        sql += GetInsertConflictSQL(tableInfo, tableSchema, updateFields, isUpdateField);
    }
    if (!localPkNames.empty()) {
        sql += " RETURNING ";
        for (const auto &pk : localPkNames) {
            sql += pk + ",";
        }
        sql.pop_back();
    }
    return sql;
}

std::string SQLiteSingleVerRelationalStorageExecutor::GetInsertConflictSQL(const TableInfo &tableInfo,
    const TableSchema &tableSchema, const std::vector<Field> &updateFields, bool &isUpdateField)
{
    if (tableInfo.IsNoPkTable()) {
        isUpdateField = false;
        return "";
    }
    std::vector<std::string> conflictFields;
    std::vector<std::string> cloudPkFields;
    std::vector<std::string> cloudDupFields;
    for (const auto &field : tableSchema.fields) {
        if (field.primary) {
            cloudPkFields.push_back(field.colName);
        }
        if (field.dupCheckCol) {
            cloudDupFields.push_back(field.colName);
        }
    }
    for (const auto &def : tableInfo.GetUniqueDefine()) {
        if (DBCommon::IsSameWithoutOrder(def, cloudDupFields)) {
            conflictFields = def;
            break;
        }
    }
    if (conflictFields.empty()) {
        auto localPkDefine = tableInfo.GetPrimaryKeyDefine();
        if (DBCommon::IsSameWithoutOrder(localPkDefine, cloudPkFields)) {
            conflictFields = localPkDefine;
        }
    }

    if (conflictFields.empty()) {
        isUpdateField = false;
        return "";
    }
    std::string sql = " ON CONFLICT(";
    for (const auto &key : conflictFields) {
        sql += key + ",";
    }
    sql.pop_back();
    sql += ") DO UPDATE SET ";
    for (const auto &field : updateFields) {
        sql += field.colName + "=?,";
    }
    sql.pop_back();
    return sql;
}

int SQLiteSingleVerRelationalStorageExecutor::DeleteCloudDataLog(const TrackerTable &tracker,
    const std::string &logTableName, const std::string &condition) const
{
    std::string cleanLogSql = "DELETE FROM '" + logTableName + "' WHERE " + condition;
    if (!tracker.IsTableNameEmpty()) {
        cleanLogSql += " AND " + tracker.IsEmptyExtendSQL();
    }
    auto errCode = SQLiteUtils::ExecuteRawSQL(dbHandle_, cleanLogSql);
    if (errCode != E_OK) {
        LOGE("Failed to delete cloud data on log table, %d.", errCode);
        return errCode;
    }
    if (tracker.IsTableNameEmpty()) {
        return errCode;
    }
    cleanLogSql = "UPDATE '" + logTableName + "' SET data_key=-1,flag=" +
        DBCommon::FlagToStr(LogInfoFlag::FLAG_DELETE) + ",cloud_gid='', version='' WHERE " + condition;
    errCode = SQLiteUtils::ExecuteRawSQL(dbHandle_, cleanLogSql);
    if (errCode != E_OK) {
        LOGE("Failed to delete cloud data on log table, %d.", errCode);
    }
    return errCode;
}
} // namespace DistributedDB
#endif  // RELATIONAL_STORE
