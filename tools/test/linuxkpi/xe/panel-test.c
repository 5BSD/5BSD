/* Query the existing Xe panel configuration without requesting a modeset. */
#include <err.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <xf86drm.h>
#include <xf86drmMode.h>

int
main(int argc, char **argv)
{
	drmModeResPtr res;
	drmModeConnectorPtr conn;
	drmModeEncoderPtr enc;
	drmModeCrtcPtr crtc;
	drmVersionPtr version;
	uint64_t first, last, start, end;
	int fd, i;

	if (argc != 2)
		errx(2, "usage: %s /dev/dri/card0", argv[0]);
	fd = open(argv[1], O_RDONLY | O_CLOEXEC);
	if (fd == -1)
		err(1, "%s", argv[1]);
	if (drmGetNodeTypeFromFd(fd) != DRM_NODE_PRIMARY)
		errx(1, "expected a DRM primary node");
	version = drmGetVersion(fd);
	if (version == NULL || version->name == NULL ||
	    strcmp(version->name, "xe") != 0)
		errx(1, "expected the xe kernel driver");
	drmFreeVersion(version);
	res = drmModeGetResources(fd);
	if (res == NULL)
		err(1, "get display resources");
	for (i = 0; i < res->count_connectors; i++) {
		conn = drmModeGetConnectorCurrent(fd, res->connectors[i]);
		if (conn == NULL)
			err(1, "get connector %u", res->connectors[i]);
		if (conn->connector_type == DRM_MODE_CONNECTOR_eDP &&
		    conn->connection == DRM_MODE_CONNECTED && conn->encoder_id)
			break;
		drmModeFreeConnector(conn);
	}
	if (i == res->count_connectors)
		errx(1, "no connected eDP panel with an encoder");
	enc = drmModeGetEncoder(fd, conn->encoder_id);
	if (enc == NULL || !enc->crtc_id)
		errx(1, "no display controller assigned to panel");
	crtc = drmModeGetCrtc(fd, enc->crtc_id);
	if (crtc == NULL || !crtc->mode_valid || !crtc->buffer_id)
		errx(1, "no active panel mode and framebuffer");
	printf("eDP-%u, %ux%u at %u Hz, CRTC %u, framebuffer %u\n",
	    conn->connector_type_id, crtc->mode.hdisplay, crtc->mode.vdisplay,
	    crtc->mode.vrefresh, crtc->crtc_id, crtc->buffer_id);
	if (drmCrtcGetSequence(fd, crtc->crtc_id, &first, &start) != 0)
		err(1, "get initial refresh sequence");
	if (usleep(250000) != 0)
		err(1, "usleep");
	if (drmCrtcGetSequence(fd, crtc->crtc_id, &last, &end) != 0)
		err(1, "get final refresh sequence");
	if (last <= first || end <= start)
		errx(1, "panel refresh sequence or timestamp did not advance");
	printf("PASS: %" PRIu64 " refreshes in %.1f ms\n", last - first,
	    (end - start) / 1e6);
	drmModeFreeCrtc(crtc);
	drmModeFreeEncoder(enc);
	drmModeFreeConnector(conn);
	drmModeFreeResources(res);
	close(fd);
	return (0);
}
