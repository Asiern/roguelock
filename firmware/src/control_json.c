#include "control_json.h"

#include <zephyr/data/json.h>
#include <zephyr/sys/util.h>

static const struct json_obj_descr request_descr[] = {
    JSON_OBJ_DESCR_PRIM(struct control_request, id, JSON_TOK_NUMBER),
    JSON_OBJ_DESCR_PRIM(struct control_request, cmd, JSON_TOK_STRING),
    JSON_OBJ_DESCR_PRIM(struct control_request, security, JSON_TOK_STRING),
    JSON_OBJ_DESCR_ARRAY(struct control_request, flaws, 8, flaws_count, JSON_TOK_STRING),
    JSON_OBJ_DESCR_PRIM(struct control_request, psk, JSON_TOK_STRING),
    JSON_OBJ_DESCR_PRIM(struct control_request, user_id, JSON_TOK_NUMBER),
    JSON_OBJ_DESCR_PRIM(struct control_request, key, JSON_TOK_STRING),
    JSON_OBJ_DESCR_PRIM(struct control_request, state, JSON_TOK_STRING),
};

int64_t control_json_parse(char *line, size_t length, struct control_request *request)
{
    return json_obj_parse(line, length, request_descr, ARRAY_SIZE(request_descr), request);
}
