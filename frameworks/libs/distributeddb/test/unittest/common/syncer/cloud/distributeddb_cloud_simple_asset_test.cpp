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
#ifdef RELATIONAL_STORE
#include "cloud/cloud_sync_tag_assets.h"
#include <gtest/gtest.h>

using namespace testing::ext;
using namespace DistributedDB;
using namespace std;

namespace {
constexpr const char *FIELD_NAME = "field";
constexpr const char *PK_NAME = "id";
constexpr const char *CLOUD_GID = "cloud_gid";
constexpr const char *CLOUD_ASSET_ID = "cloud_asset_id";

class DistributedDBCloudSimpleAssetTest : public testing::Test {
public:
    static void SetUpTestCase(void);
    static void TearDownTestCase(void);
    void SetUp();
    void TearDown();
};

void DistributedDBCloudSimpleAssetTest::SetUpTestCase()
{
}

void DistributedDBCloudSimpleAssetTest::TearDownTestCase()
{
}

void DistributedDBCloudSimpleAssetTest::SetUp()
{
}

void DistributedDBCloudSimpleAssetTest::TearDown()
{
}

Asset BuildAsset(const string &name, const string &hash, const string &assetId = "")
{
    Asset asset;
    asset.name = name;
    asset.hash = hash;
    asset.assetId = assetId;
    asset.status = static_cast<uint32_t>(AssetStatus::NORMAL);
    return asset;
}

VBucket BuildCloudRecord(const Type &assetValue)
{
    VBucket record;
    record[PK_NAME] = static_cast<int64_t>(1);
    record[FIELD_NAME] = assetValue;
    return record;
}

AssetRecordInfo BuildAssetRecordInfo(const Field &field)
{
    AssetRecordInfo info;
    info.isSkipDownloadAsset = false;
    info.idx = 0;
    info.assetFields = {field};
    info.dataInfo.cloudLogInfo.cloudGid = CLOUD_GID;
    return info;
}

ICloudSyncer::SyncParam BuildSyncParam(const VBucket &cloudRecord)
{
    ICloudSyncer::SyncParam param;
    param.downloadData.data.push_back(cloudRecord);
    param.downloadData.opType.push_back(OpType::UPDATE);
    param.pkColNames = {PK_NAME};
    param.isSinglePrimaryKey = true;
    return param;
}

VBucket RunTagDownloadAssetsTempPath(const Field &field, const VBucket &cloudRecord, VBucket &localAssetInfo)
{
    AssetRecordInfo info = BuildAssetRecordInfo(field);
    ICloudSyncer::SyncParam param = BuildSyncParam(cloudRecord);
    int ret = CloudSyncTagAssets::TagDownloadAssetsTempPath(info, param, localAssetInfo);
    EXPECT_EQ(ret, E_OK);
    return param.downloadData.data[0];
}

void AssertAssetResult(const VBucket &result, const string &assetId, AssetOpType flag, const string &hash)
{
    auto it = result.find(FIELD_NAME);
    ASSERT_NE(it, result.end());
    ASSERT_EQ(it->second.index(), TYPE_INDEX<Asset>);
    const auto &resultAsset = std::get<Asset>(it->second);
    EXPECT_EQ(resultAsset.assetId, assetId);
    EXPECT_EQ(resultAsset.flag, static_cast<uint32_t>(flag));
    EXPECT_EQ(resultAsset.hash, hash);
}

void AssertAssetsResult(const VBucket &result, const string &assetId, AssetOpType flag, const string &hash)
{
    auto it = result.find(FIELD_NAME);
    ASSERT_NE(it, result.end());
    ASSERT_EQ(it->second.index(), TYPE_INDEX<Assets>);
    const auto &resultAssets = std::get<Assets>(it->second);
    ASSERT_EQ(resultAssets.size(), 1u);
    EXPECT_EQ(resultAssets[0].assetId, assetId);
    EXPECT_EQ(resultAssets[0].flag, static_cast<uint32_t>(flag));
    EXPECT_EQ(resultAssets[0].hash, hash);
}

/*
 * @tc.name: DownloadAssetForDupDataTest001
 * @tc.desc: Test tag asset with diff hash and downloading.
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: zqq
 */
HWTEST_F(DistributedDBCloudSimpleAssetTest, TagAsset001, TestSize.Level0)
{
    /**
     * @tc.steps:step1. Local asset is downloading.
     */
    Asset asset;
    asset.name = "test";
    asset.hash = "insert";
    asset.status = static_cast<int64_t>(AssetStatus::DOWNLOADING);
    VBucket beCovered;
    Assets beCoveredAssets;
    beCoveredAssets.push_back(asset);
    beCovered["field"] = beCoveredAssets;
    /**
     * @tc.steps:step2. Cloud asset has diff hash.
     */
    VBucket covered;
    Assets coveredAssets;
    asset.hash = "update";
    asset.status = static_cast<int64_t>(AssetStatus::NORMAL);
    coveredAssets.push_back(asset);
    covered["field"] = coveredAssets;
    /**
     * @tc.steps:step3. Tag assets.
     * @tc.expected: step3. Local asset change hash
     */
    Field field;
    field.colName = "field";
    field.type = TYPE_INDEX<Assets>;
    int errCode = E_OK;
    TagAssetsInfo tagAssetsInfo = {covered, beCovered, false, false};
    Assets res = CloudSyncTagAssets::TagAssetsInSingleCol(tagAssetsInfo, field, errCode);
    for (const auto &item : res) {
        EXPECT_EQ(item.hash, asset.hash);
    }
}

/*
 * @tc.name: TempPathAssetIdPreserved001
 * @tc.desc: Test cloud assetId preserved when local and cloud asset have same hash (NO_CHANGE).
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: xfz
 */
HWTEST_F(DistributedDBCloudSimpleAssetTest, TempPathAssetIdPreserved001, TestSize.Level1)
{
    /**
     * @tc.steps:step1. Cloud record has asset with assetId and NORMAL status.
     */
    Asset cloudAsset = BuildAsset("test", "same_hash", CLOUD_ASSET_ID);
    VBucket cloudRecord = BuildCloudRecord(cloudAsset);

    /**
     * @tc.steps:step2. Local record has same asset name and hash, but empty assetId.
     */
    Asset localAsset = BuildAsset("test", "same_hash");
    VBucket localAssetInfo;
    localAssetInfo[FIELD_NAME] = localAsset;

    /**
     * @tc.steps:step3. Call TagDownloadAssetsTempPath.
     * @tc.expected: step3. Cloud record's assetId is preserved (not cleared by empty local assetId).
     */
    Field field;
    field.colName = FIELD_NAME;
    field.type = TYPE_INDEX<Asset>;
    VBucket result = RunTagDownloadAssetsTempPath(field, cloudRecord, localAssetInfo);
    AssertAssetResult(result, CLOUD_ASSET_ID, AssetOpType::NO_CHANGE, "same_hash");
}

/*
 * @tc.name: TempPathAssetIdPreserved002
 * @tc.desc: Test cloud assetId preserved for Assets type with same hash (NO_CHANGE).
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: xfz
 */
HWTEST_F(DistributedDBCloudSimpleAssetTest, TempPathAssetIdPreserved002, TestSize.Level1)
{
    /**
     * @tc.steps:step1. Cloud record has Assets with assetId and NORMAL status.
     */
    Asset cloudAsset = BuildAsset("test", "same_hash", CLOUD_ASSET_ID);
    VBucket cloudRecord = BuildCloudRecord(Assets{cloudAsset});

    /**
     * @tc.steps:step2. Local record has same asset name and hash, but empty assetId.
     */
    Asset localAsset = BuildAsset("test", "same_hash");
    VBucket localAssetInfo;
    localAssetInfo[FIELD_NAME] = Assets{localAsset};

    /**
     * @tc.steps:step3. Call TagDownloadAssetsTempPath.
     * @tc.expected: step3. Cloud record's assetId is preserved (not cleared by empty local assetId).
     */
    Field field;
    field.colName = FIELD_NAME;
    field.type = TYPE_INDEX<Assets>;
    VBucket result = RunTagDownloadAssetsTempPath(field, cloudRecord, localAssetInfo);
    AssertAssetsResult(result, CLOUD_ASSET_ID, AssetOpType::NO_CHANGE, "same_hash");
}

/*
 * @tc.name: TempPathAssetIdPreserved003
 * @tc.desc: Test cloud assetId preserved when local and cloud asset have different hash (UPDATE branch).
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: xfz
 */
HWTEST_F(DistributedDBCloudSimpleAssetTest, TempPathAssetIdPreserved003, TestSize.Level1)
{
    /**
     * @tc.steps:step1. Cloud record has asset with assetId and different hash from local.
     */
    Asset cloudAsset = BuildAsset("test", "cloud_hash", CLOUD_ASSET_ID);
    VBucket cloudRecord = BuildCloudRecord(cloudAsset);

    /**
     * @tc.steps:step2. Local record has same asset name but different hash, empty assetId.
     */
    Asset localAsset = BuildAsset("test", "local_hash");
    VBucket localAssetInfo;
    localAssetInfo[FIELD_NAME] = localAsset;

    /**
     * @tc.steps:step3. Call TagDownloadAssetsTempPath.
     * @tc.expected: step3. Cloud wins, cloud assetId preserved, flag is UPDATE.
     */
    Field field;
    field.colName = FIELD_NAME;
    field.type = TYPE_INDEX<Asset>;
    VBucket result = RunTagDownloadAssetsTempPath(field, cloudRecord, localAssetInfo);
    AssertAssetResult(result, CLOUD_ASSET_ID, AssetOpType::UPDATE, "cloud_hash");
}

/*
 * @tc.name: MergeAssetWithIdPreserveAssetId001
 * @tc.desc: Test cloud assetId preserved and local-only asset added in MergeAssetWithId.
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: xfz
 */
HWTEST_F(DistributedDBCloudSimpleAssetTest, MergeAssetWithIdPreserveAssetId001, TestSize.Level1)
{
    /**
     * @tc.steps:step1. Cloud has asset "a1" with assetId; local has "a1"(no id) and "a2"(cloud absent).
     */
    VBucket cloud = BuildCloudRecord(Assets{BuildAsset("a1", "cloud_hash", CLOUD_ASSET_ID)});
    VBucket local = BuildCloudRecord(Assets{BuildAsset("a1", "local_hash"), BuildAsset("a2", "only_hash")});

    /**
     * @tc.steps:step2. MergeAssetWithId.
     * @tc.expected: step2. "a1" keeps cloud assetId with local hash; "a2" added from local.
     */
    CloudSyncTagAssets::MergeAssetWithId(cloud, local);

    const auto &res = std::get<Assets>(cloud[FIELD_NAME]);
    ASSERT_EQ(res.size(), 2u);
    auto findFn = [](const Assets &v, const string &name) {
        return std::find_if(v.begin(), v.end(),
            [&name](const Asset &a) { return a.name == name; }); };
    auto it1 = findFn(res, "a1");
    ASSERT_NE(it1, res.end());
    EXPECT_EQ(it1->assetId, CLOUD_ASSET_ID);
    EXPECT_EQ(it1->hash, "local_hash");
    auto it2 = findFn(res, "a2");
    ASSERT_NE(it2, res.end());
    EXPECT_EQ(it2->assetId, "");
    EXPECT_EQ(it2->hash, "only_hash");
}
}
#endif
