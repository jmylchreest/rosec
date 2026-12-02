// Verify a single password for the invoking account using the enrollment PAM service.
#include <pwd.h>
#include <security/pam_appl.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <unistd.h>

#ifndef ENROLL_PAM_DIR
#define ENROLL_PAM_DIR "/etc/pam.d"
#endif
#define SERVICE "rosec-enroll"

struct credential {
    char password[PAM_MAX_RESP_SIZE];
    bool supplied;
};

static int converse(int count, const struct pam_message **msgs,
                    struct pam_response **out, void *data)
{
    struct credential *cred = data;
    if (count <= 0 || count > PAM_MAX_NUM_MSG)
        return PAM_CONV_ERR;
    struct pam_response *responses = calloc((size_t)count, sizeof(*responses));
    if (!responses)
        return PAM_BUF_ERR;
    for (int i = 0; i < count; ++i) {
        if (msgs[i]->msg_style == PAM_TEXT_INFO || msgs[i]->msg_style == PAM_ERROR_MSG)
            continue;
        if (msgs[i]->msg_style != PAM_PROMPT_ECHO_OFF || cred->supplied ||
            !(responses[i].resp = strdup(cred->password))) {
            for (int j = 0; j < i; ++j) {
                if (responses[j].resp) {
                    explicit_bzero(responses[j].resp, strlen(responses[j].resp));
                    free(responses[j].resp);
                }
            }
            free(responses);
            return PAM_CONV_ERR;
        }
        cred->supplied = true;
    }
    *out = responses;
    return PAM_SUCCESS;
}

int main(void)
{
    if (prctl(PR_SET_DUMPABLE, 0) || access(ENROLL_PAM_DIR "/" SERVICE, R_OK))
        return 2;
    struct passwd *user = getpwuid(getuid());
    if (!user || geteuid() != getuid())
        return 2;
    struct credential cred = {0};
    size_t len = fread(cred.password, 1, sizeof(cred.password), stdin);
    int status = PAM_AUTH_ERR;
    if (!ferror(stdin) && len && len < sizeof(cred.password) &&
        !memchr(cred.password, '\0', len)) {
        struct pam_conv conv = {converse, &cred};
        pam_handle_t *pam = NULL;
        status = pam_start_confdir(SERVICE, user->pw_name, &conv, ENROLL_PAM_DIR, &pam);
        if (status == PAM_SUCCESS) {
            status = pam_authenticate(pam, PAM_DISALLOW_NULL_AUTHTOK);
            if (pam_end(pam, status) != PAM_SUCCESS)
                status = PAM_SYSTEM_ERR;
        }
    }
    explicit_bzero(cred.password, sizeof(cred.password));
    return status == PAM_SUCCESS && cred.supplied ? 0 : 1;
}
