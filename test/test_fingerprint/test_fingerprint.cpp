#include <unity.h>
#include "canary_fingerprint.h"
using namespace canary;

void setUp() {}
void tearDown() {}

static size_t beacon(uint8_t* frame) {
    frame[0] = 0x80;
    frame[32] = 100;
    frame[34] = 0x11;
    const uint8_t elements[] = {
        0, 0, 1, 2, 0x82, 0x84, 3, 1, 6, 5, 4, 0, 1, 0, 0,
        48, 20, 1, 0, 0, 15, 172, 4, 1, 0, 0, 15, 172, 4,
        1, 0, 0, 15, 172, 2, 128, 0
    };
    memcpy(frame + 36, elements, sizeof(elements));
    return 36 + sizeof(elements);
}

static void test_stable_and_changed_fields() {
    uint8_t f[128] = {};
    size_t n = beacon(f);
    BeaconProfile a = {}, b = {};
    TEST_ASSERT_TRUE(parseBeaconProfile(f, n, a));
    f[24]++; f[22]++; f[44]++; f[47]++;
    TEST_ASSERT_TRUE(parseBeaconProfile(f, n, b));
    TEST_ASSERT_EQUAL(0, a.differences(b));
    f[n-2] ^= 0x40;
    TEST_ASSERT_TRUE(parseBeaconProfile(f, n, b));
    TEST_ASSERT_EQUAL(PROFILE_SECURITY, a.differences(b));
    f[32]++; f[34] ^= 0x10; f[40]++;
    f[n] = 45; f[n+1] = 26;
    TEST_ASSERT_TRUE(parseBeaconProfile(f, n+28, b));
    TEST_ASSERT_EQUAL(31, a.differences(b));
}

static void test_reject_incomplete_or_duplicate_elements() {
    uint8_t f[128] = {};
    const size_t n = beacon(f);
    BeaconProfile p = {};
    TEST_ASSERT_FALSE(parseBeaconProfile(nullptr, n, p));
    for (size_t i = 0; i < 42; ++i) TEST_ASSERT_FALSE(parseBeaconProfile(f, i, p));
    for (size_t i = 52; i < n; ++i) TEST_ASSERT_FALSE(parseBeaconProfile(f, i, p));
    TEST_ASSERT_FALSE(parseBeaconProfile(f, n+2, p));
    f[59] = 255;
    TEST_ASSERT_FALSE(parseBeaconProfile(f, n, p));
    f[59] = 1; f[65] = 255;
    TEST_ASSERT_FALSE(parseBeaconProfile(f, n, p));
}

static void test_freeze_and_recovery() {
    BeaconProfile base = {}, other = {};
    other.interval = 101;
    ProfileTracker t = {};
    TEST_ASSERT_FALSE(t.observe(other, false));
    TEST_ASSERT_FALSE(t.learned);
    TEST_ASSERT_FALSE(t.observe(base, true));
    TEST_ASSERT_FALSE(t.observe(other, true));
    TEST_ASSERT_TRUE(t.observe(other, false));
    TEST_ASSERT_EQUAL(PROFILE_TIMING, t.reported);
    TEST_ASSERT_FALSE(t.observe(other, false));
    TEST_ASSERT_TRUE(t.observe(base, false));
    TEST_ASSERT_EQUAL(0, t.reported);
    TEST_ASSERT_FALSE(t.observe(base, false));
}

static void test_scan_schedule() {
    BeaconCoverage c = {};
    TEST_ASSERT_TRUE(c.needScan(20000, 0));
    c.heard = true;
    TEST_ASSERT_FALSE(c.needScan(40000, 20000));
    TEST_ASSERT_TRUE(c.needScan(60000, 20000));
    c.heard = c.verify = true;
    TEST_ASSERT_TRUE(c.needScan(80000, 60000));
    TEST_ASSERT_FALSE(c.verify);
    c.heard = true;
    TEST_ASSERT_TRUE(c.needScan(260000, 80000));
    c.heard = true;
    TEST_ASSERT_FALSE(c.needScan(10000, UINT32_MAX - 10000));
    TEST_ASSERT_EQUAL(6, c.checks);
    TEST_ASSERT_EQUAL(2, c.skipped);
}

int main() {
    UNITY_BEGIN();
    RUN_TEST(test_stable_and_changed_fields);
    RUN_TEST(test_reject_incomplete_or_duplicate_elements);
    RUN_TEST(test_freeze_and_recovery);
    RUN_TEST(test_scan_schedule);
    return UNITY_END();
}
