#include <unity.h>
#include "canary_ble_health.h"
using namespace canary;
void setUp() {}
void tearDown() {}

static void diagnostic_packet() {
    uint8_t bytes[24];
    encodeHealth(bytes, 2, 3, 12, {953, 1, 2, 9, 4, 3, 1});
    const uint8_t expected[] = {64,0,2,9,3,61,12,0,61,185,3,61,1,0,
                                89,2,89,9,89,4,89,3,89,1};
    TEST_ASSERT_EQUAL_UINT8_ARRAY(expected, bytes, 24);
}

static void coverage_window() {
    ListenMeter meter = {};
    TEST_ASSERT_EQUAL(0, meter.sample(10, 0));
    TEST_ASSERT_EQUAL(0, meter.sample(2000, 1000));
    TEST_ASSERT_EQUAL(953, meter.sample(30010, 28590));
    TEST_ASSERT_EQUAL(953, meter.sample(30011, 28591));
    TEST_ASSERT_EQUAL(1000, meter.sample(60010, 58590));
}

static void coverage_rollover() {
    ListenMeter meter = {};
    meter.sample(UINT32_MAX-9999, UINT32_MAX-9999);
    TEST_ASSERT_EQUAL(900, meter.sample(20000, 17000));
}

int main() {
    UNITY_BEGIN();
    RUN_TEST(diagnostic_packet);
    RUN_TEST(coverage_window);
    RUN_TEST(coverage_rollover);
    return UNITY_END();
}
