#include "control_json.h"

#include <assert.h>
#include <string.h>

int main(void)
{
    char configure[] = "{\"id\":7,\"cmd\":\"configure\",\"security\":\"plaintext\","
                       "\"flaws\":[\"reuse_challenge\",\"skip_auth\"]}";
    struct control_request request = {0};
    int64_t fields = control_json_parse(configure, strlen(configure), &request);
    assert(fields == (CONTROL_FIELD_ID | CONTROL_FIELD_CMD | CONTROL_FIELD_SECURITY |
                      CONTROL_FIELD_FLAWS));
    assert(request.id == 7 && strcmp(request.cmd, "configure") == 0);
    assert(strcmp(request.security, "plaintext") == 0 && request.flaws_count == 2);
    assert(strcmp(request.flaws[0], "reuse_challenge") == 0);
    assert(strcmp(request.flaws[1], "skip_auth") == 0);

    char empty[] = "{\"id\":8,\"cmd\":\"configure\",\"flaws\":[]}";
    memset(&request, 0, sizeof(request));
    fields = control_json_parse(empty, strlen(empty), &request);
    assert((fields & CONTROL_FIELD_FLAWS) && request.flaws_count == 0);

    char set_user[] = "{\"id\":9,\"cmd\":\"set_user\",\"user_id\":65535,\"key\":\"00\"}";
    memset(&request, 0, sizeof(request));
    fields = control_json_parse(set_user, strlen(set_user), &request);
    assert((fields & CONTROL_FIELD_USER_ID) && request.user_id == 65535);
    assert(strcmp(request.key, "00") == 0);

    char bad[] = "{\"id\":1,\"cmd\":\"configure\",\"flaws\":\"skip_auth\"}";
    memset(&request, 0, sizeof(request));
    assert(control_json_parse(bad, strlen(bad), &request) < 0);
}
