#include <zephyr/bluetooth/att.h>
#include <zephyr/bluetooth/gatt.h>
#include <zephyr/bluetooth/uuid.h>
#include <zephyr/sys/util.h>

extern int rl_ble_receive(struct bt_conn *connection, const void *data, uint16_t length);

static const struct bt_uuid_128 service_uuid = BT_UUID_INIT_128(
    BT_UUID_128_ENCODE(0x9a7e0001, 0x6f2b, 0x4c1e, 0x9b8a, 0x526f67754c6b));
static const struct bt_uuid_128 rx_uuid = BT_UUID_INIT_128(
    BT_UUID_128_ENCODE(0x9a7e0002, 0x6f2b, 0x4c1e, 0x9b8a, 0x526f67754c6b));
static const struct bt_uuid_128 tx_uuid = BT_UUID_INIT_128(
    BT_UUID_128_ENCODE(0x9a7e0003, 0x6f2b, 0x4c1e, 0x9b8a, 0x526f67754c6b));

static ssize_t write_rx(struct bt_conn *connection, const struct bt_gatt_attr *attr,
                        const void *data, uint16_t length, uint16_t offset, uint8_t flags)
{
    ARG_UNUSED(attr);
    ARG_UNUSED(flags);
    if (offset) return BT_GATT_ERR(BT_ATT_ERR_INVALID_OFFSET);
    if (rl_ble_receive(connection, data, length)) return BT_GATT_ERR(BT_ATT_ERR_INSUFFICIENT_RESOURCES);
    return length;
}

static void ccc_changed(const struct bt_gatt_attr *attr, uint16_t value)
{
    ARG_UNUSED(attr);
    ARG_UNUSED(value);
}

BT_GATT_SERVICE_DEFINE(roguelock_service,
    BT_GATT_PRIMARY_SERVICE(&service_uuid),
    BT_GATT_CHARACTERISTIC(&rx_uuid.uuid, BT_GATT_CHRC_WRITE | BT_GATT_CHRC_WRITE_WITHOUT_RESP,
                           BT_GATT_PERM_WRITE, NULL, write_rx, NULL),
    BT_GATT_CHARACTERISTIC(&tx_uuid.uuid, BT_GATT_CHRC_NOTIFY, BT_GATT_PERM_NONE,
                           NULL, NULL, NULL),
    BT_GATT_CCC(ccc_changed, BT_GATT_PERM_READ | BT_GATT_PERM_WRITE));

const struct bt_gatt_attr *rl_notify_attribute(void)
{
    return &roguelock_service.attrs[4];
}
