#include <unity.h>
#include "canary_incident.h"
using namespace canary;

void setUp() {}
void tearDown() {}

static void lifecycle() {
    Incident a = {};
    a.note(BURST, 0);
    TEST_ASSERT_TRUE(a.evaluate(0, 60000) == IncidentStep::None);
    a.note(CLONE, 20000);
    TEST_ASSERT_TRUE(a.evaluate(20000, 60000) == IncidentStep::Start);
    a.note(CLONE, 25000);
    TEST_ASSERT_TRUE(a.evaluate(25000, 60000) == IncidentStep::None);
    a.note(SECURITY_IE, 30000);
    TEST_ASSERT_TRUE(a.evaluate(30000, 60000) == IncidentStep::Update);
    TEST_ASSERT_TRUE(a.evaluate(60000, 60000) == IncidentStep::End);
    TEST_ASSERT_TRUE(a.evaluate(60001, 60000) == IncidentStep::None);
}

static void independent_aps_and_cross_bssid() {
    Incident a = {}, b = {};
    a.note(BURST, 20);
    b.note(CLONE, 21);
    b.note(SECURITY_IE, 22);
    TEST_ASSERT_TRUE(a.evaluate(23, 60000) == IncidentStep::None);
    TEST_ASSERT_TRUE(b.evaluate(23, 60000) == IncidentStep::None);
    b.note(DOWNGRADE, 24);
    TEST_ASSERT_TRUE(b.evaluate(24, 60000) == IncidentStep::Start);
    TEST_ASSERT_FALSE(b.reported & Incident::signalMask(CLONE));
    b.beginScan();
    TEST_ASSERT_TRUE(b.evaluate(25, 60000) == IncidentStep::End);
}

static void recovery_and_reverse_order() {
    Incident a = {};
    a.note(OPEN_AP, 0);
    a.note(SECURITY_IE, 1);
    TEST_ASSERT_TRUE(a.evaluate(1, 60000) == IncidentStep::Start);
    a.clear(SECURITY_IE);
    TEST_ASSERT_TRUE(a.evaluate(2, 60000) == IncidentStep::End);
    a.note(BURST, 3);
    TEST_ASSERT_TRUE(a.evaluate(3, 60000) == IncidentStep::Start);
    a = {};
    TEST_ASSERT_EQUAL(0, a.reported);
    TEST_ASSERT_EQUAL(0, a.present);
}

static void expiry_across_rollover() {
    Incident a = {};
    a.note(BURST, UINT32_MAX-99);
    a.note(SECURITY_IE, 10);
    TEST_ASSERT_TRUE(a.evaluate(10, 60000) == IncidentStep::Start);
    TEST_ASSERT_TRUE(a.evaluate(59900, 60000) == IncidentStep::End);
    a.note(CLONE, 60000);
    TEST_ASSERT_TRUE(a.evaluate(60000, 60000) == IncidentStep::None);
}

static void burst_identity() {
    const uint8_t x[6] = {2,0,0,0,0,1}, y[6] = {2,0,0,0,0,2};
    TEST_ASSERT_TRUE(attributableBurst(x, x, 6, 6));
    TEST_ASSERT_FALSE(attributableBurst(x, y, 6, 6));
    TEST_ASSERT_FALSE(attributableBurst(x, x, 1, 6));
    TEST_ASSERT_FALSE(attributableBurst(x, x, 0, 0));
}

int main() {
    UNITY_BEGIN();
    RUN_TEST(lifecycle);
    RUN_TEST(independent_aps_and_cross_bssid);
    RUN_TEST(recovery_and_reverse_order);
    RUN_TEST(expiry_across_rollover);
    RUN_TEST(burst_identity);
    return UNITY_END();
}
