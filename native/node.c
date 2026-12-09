#include <node_api.h>
#include <stdlib.h>
#include <stddef.h>

int shield_sqli(const char *, size_t);
int shield_xss(const char *, size_t);

typedef int (*detector)(const char *, size_t);

static napi_value inspect(napi_env env, napi_callback_info info, detector detect) {
    size_t argc = 1, length = 0, written = 0;
    napi_value args[1], result;
    if (napi_get_cb_info(env, info, &argc, args, NULL, NULL) != napi_ok ||
        argc != 1 ||
        napi_get_value_string_utf8(env, args[0], NULL, 0, &length) != napi_ok ||
        length > 65536) {
        napi_throw_type_error(env, NULL, "Invalid injection engine input");
        return NULL;
    }
    char *buffer = malloc(length + 1);
    if (!buffer) {
        napi_throw_error(env, NULL, "Injection engine allocation failed");
        return NULL;
    }
    if (napi_get_value_string_utf8(env, args[0], buffer, length + 1, &written) != napi_ok || written != length) {
        free(buffer);
        napi_throw_error(env, NULL, "Injection engine input conversion failed");
        return NULL;
    }
    int status = detect(buffer, written);
    free(buffer);
    if (napi_create_int32(env, status, &result) != napi_ok) {
        napi_throw_error(env, NULL, "Injection engine result conversion failed");
        return NULL;
    }
    return result;
}

static napi_value sqli(napi_env env, napi_callback_info info) {
    return inspect(env, info, shield_sqli);
}
static napi_value xss(napi_env env, napi_callback_info info) {
    return inspect(env, info, shield_xss);
}
static napi_value init(napi_env env, napi_value exports) {
    napi_property_descriptor properties[] = {
        { "sqli", NULL, sqli, NULL, NULL, NULL, napi_default, NULL },
        { "xss", NULL, xss, NULL, NULL, NULL, napi_default, NULL }
    };
    if (napi_define_properties(env, exports, 2, properties) != napi_ok) {
        napi_throw_error(env, NULL, "Injection engine initialization failed");
        return NULL;
    }
    return exports;
}
NAPI_MODULE(secure_shield_injection, init)
