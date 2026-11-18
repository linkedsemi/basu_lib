/* SPDX-License-Identifier: LGPL-2.1+ */

#include <errno.h>
#include <fcntl.h>
#include <unistd.h>

#include "sd-id128.h"

#ifdef __ZEPHYR__
#include <zephyr/kernel.h>
#include <config_fs.h>
#endif

#include "alloc-util.h"
#include "hexdecoct.h"
#include "id128-util.h"
#include "random-util.h"
#include "missing.h"

#include "hmac.h"

#ifdef CONFIG_FS_ROOT_MNT
#define MACHINE_ID_PATH CONFIG_FS_ROOT_MNT "/etc"
#else
#define MACHINE_ID_PATH "/etc"
#endif

_public_ char *sd_id128_to_string(sd_id128_t id, char s[SD_ID128_STRING_MAX]) {
        unsigned n;

        assert_return(s, NULL);

        for (n = 0; n < 16; n++) {
                s[n*2] = hexchar(id.bytes[n] >> 4);
                s[n*2+1] = hexchar(id.bytes[n] & 0xF);
        }

        s[32] = 0;

        return s;
}

_public_ int sd_id128_from_string(const char s[], sd_id128_t *ret) {
        unsigned n, i;
        sd_id128_t t;
        bool is_guid = false;

        assert_return(s, -EINVAL);

        for (n = 0, i = 0; n < 16;) {
                int a, b;

                if (s[i] == '-') {
                        /* Is this a GUID? Then be nice, and skip over
                         * the dashes */

                        if (i == 8)
                                is_guid = true;
                        else if (IN_SET(i, 13, 18, 23)) {
                                if (!is_guid)
                                        return -EINVAL;
                        } else
                                return -EINVAL;

                        i++;
                        continue;
                }

                a = unhexchar(s[i++]);
                if (a < 0)
                        return -EINVAL;

                b = unhexchar(s[i++]);
                if (b < 0)
                        return -EINVAL;

                t.bytes[n++] = (a << 4) | b;
        }

        if (i != (is_guid ? 36 : 32))
                return -EINVAL;

        if (s[i] != 0)
                return -EINVAL;

        if (ret)
                *ret = t;
        return 0;
}

#ifdef __ZEPHYR__

/* Persistent machine id.
 *
 * The id is created once, from the SoC TRNG (/dev/urandom -> sys_csrand_get()),
 * and never regenerated afterwards. Everything that needs a stable per-unit
 * identity derives from it:
 *
 *   - dbus-broker's bus machine id   (openbmc_zephyr_app/app/src/dbroker.c)
 *   - sd_id128_get_machine_app_specific(): IPMI Get Device GUID (netfn 0x06
 *     cmd 0x08) and the Redfish Managers/bmc UUID
 *   - the System UUID published as xyz.openbmc_project.Common.UUID:
 *     IPMI Get System GUID (netfn 0x06 cmd 0x37) and Redfish
 *     /redfish/v1/Systems/system
 */

/* Returns 0 on success, a negative errno when the file could not be written.
 * O_EXCL is passed for the case where the filesystem layer honours it
 * (littlefs/FatFs on this tree do not propagate it today), so a concurrent
 * creator is detected when it is; either way the caller re-reads the file
 * afterwards and uses what is on disk. */
static int z_machine_id_write(const char *path, sd_id128_t id) {
        char s[SD_ID128_STRING_MAX + 1];
        ssize_t n;
        int fd;

        /* 32 lowercase hex digits plus a newline, i.e. what id128_read() with
         * ID128_PLAIN accepts (32 or 33 bytes). */
        sd_id128_to_string(id, s);
        s[SD_ID128_STRING_MAX - 1] = '\n';

        fd = open(path, O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC|O_NOCTTY, 0644);
        if (fd < 0)
                return -errno;

        n = write(fd, s, SD_ID128_STRING_MAX);
        close(fd);
        if (n != SD_ID128_STRING_MAX)
                return -EIO;

        return 0;
}

static int z_machine_id_load(sd_id128_t *ret) {
        sd_id128_t disk = {}, generated;
        
        static const char *dir = MACHINE_ID_PATH;
        static bool dir_ready;

        if (!dir_ready)
        {
                const int ret = fs_mkdir(dir);

                /* Leave it for a later caller if the volume is not up yet; the library
                * then falls back to a per-boot identity instead of failing outright. */
                if (ret == 0 || ret == -EEXIST)
                {
                        dir_ready = true;
                }
        }

        const char *path = MACHINE_ID_PATH "/machine-id";
        int i, r;

        r = id128_read(path, ID128_PLAIN, &disk);
        if (r >= 0 && !sd_id128_is_null(disk)) {
                *ret = disk;
                return 0;
        }

        if (random_bytes(generated.bytes, sizeof(generated.bytes)) < 0)
                return -ENOMEDIUM;

        if (z_machine_id_write(path, generated) >= 0) {
                /* Read back rather than trust our own value: if the broker and
                 * a service asked at the same time, the file holds the winner's
                 * id and both of them have to agree on it. */
                r = id128_read(path, ID128_PLAIN, &disk);
                if (r >= 0 && !sd_id128_is_null(disk)) {
                        *ret = disk;
                        return 0;
                }
                *ret = generated;
                return 0;
        }

        /* Could not create it (already there from another thread that is still
         * writing, or the volume is not writable / out of space). Re-read to
         * converge on whatever ends up on disk. */
        for (i = 0; i < 20; i++) {
                r = id128_read(path, ID128_PLAIN, &disk);
                if (r >= 0 && !sd_id128_is_null(disk)) {
                        *ret = disk;
                        return 0;
                }
                k_usleep(1000);
        }

        /* Degraded: hand out the value generated for this boot. The identity
         * then changes on the next reboot, which is still better than failing
         * every consumer that asks for a GUID. */
        *ret = generated;
        return 0;
}

#endif /* __ZEPHYR__ */

_public_ int sd_id128_get_machine(sd_id128_t *ret) {
        static thread_local sd_id128_t saved_machine_id = {};
        int r;

        assert_return(ret, -EINVAL);

        if (sd_id128_is_null(saved_machine_id)) {
#ifdef __ZEPHYR__
                r = z_machine_id_load(&saved_machine_id);
                if (r < 0)
                        return r;
#else
                r = id128_read("/etc/machine-id", ID128_PLAIN, &saved_machine_id);
                if (r < 0) {
                        r = id128_read("/var/lib/dbus/machine-id", ID128_PLAIN, &saved_machine_id);
                        if (r < 0)
                                return r;
                }
#endif

                if (sd_id128_is_null(saved_machine_id))
                        return -ENOMEDIUM;
        }

        *ret = saved_machine_id;
        return 0;
}

_public_ int sd_id128_get_boot(sd_id128_t *ret) {
        static thread_local sd_id128_t saved_boot_id = {};
        int r;

        assert_return(ret, -EINVAL);

        if (sd_id128_is_null(saved_boot_id)) {
                r = id128_read("/proc/sys/kernel/random/boot_id", ID128_UUID, &saved_boot_id);
                if (r < 0)
                        return r;
        }

        *ret = saved_boot_id;
        return 0;
}

static sd_id128_t make_v4_uuid(sd_id128_t id) {
        /* Stolen from generate_random_uuid() of drivers/char/random.c
         * in the kernel sources */

        /* Set UUID version to 4 --- truly random generation */
        id.bytes[6] = (id.bytes[6] & 0x0F) | 0x40;

        /* Set the UUID variant to DCE */
        id.bytes[8] = (id.bytes[8] & 0x3F) | 0x80;

        return id;
}

_public_ int sd_id128_randomize(sd_id128_t *ret) {
        sd_id128_t t;
        int r;

        assert_return(ret, -EINVAL);

        r = random_bytes(&t, sizeof t);
        if (r < 0)
                return r;

        /* Turn this into a valid v4 UUID, to be nice. Note that we
         * only guarantee this for newly generated UUIDs, not for
         * pre-existing ones. */

        *ret = make_v4_uuid(t);
        return 0;
}

_public_ int sd_id128_get_machine_app_specific(sd_id128_t app_id, sd_id128_t *ret) {
        /* Last-resort base id. It is only used when the machine id cannot be
         * read or created; every unit then reports the same value. This is the
         * historic behaviour of this port and is kept so that a failure never
         * leaves the caller with an uninitialised id (ipmid ignores the return
         * value of this call). */
        sd_id128_t id = \
        ((sd_id128_t) { .bytes = { \
                0x12, 0x34, 0x56, 0x78, \
                0x9A, 0xBC, 0xDE, 0xF1, \
                0x23, 0x45, 0x67, 0x89, \
                0xAB, 0xCD, 0xEF, 0x12 \
        } });

        assert_return(ret, -EINVAL);

        /* Base the derived id on the real machine id: that is what makes the
         * IPMI Get Device GUID (0x08) and the Redfish Managers/bmc UUID unique
         * per unit instead of being one constant shared by every BMC. */
        (void) sd_id128_get_machine(&id);

        return sd_id128_get_app_specific(id, app_id, ret);
}


_public_ int sd_id128_get_app_specific(sd_id128_t base, sd_id128_t app_id, sd_id128_t *ret) {
        assert_cc(sizeof(sd_id128_t) < SHA256_DIGEST_SIZE); /* Check that we don't need to pad with zeros. */
        union {
                uint8_t hmac[SHA256_DIGEST_SIZE];
                sd_id128_t result;
        } buf;

        assert_return(ret, -EINVAL);
        assert_return(!sd_id128_is_null(app_id), -ENXIO);

        hmac_sha256(&base, sizeof(base), &app_id, sizeof(app_id), buf.hmac);

        /* Take only the first half. */
        *ret = id128_make_v4_uuid(buf.result);
        return 0;
}
