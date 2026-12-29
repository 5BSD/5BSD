/* Run against the Lunar Lake render node after booting the test kernel. */
#include <EGL/egl.h>
#include <EGL/eglext.h>
#include <GLES3/gl3.h>
#include <err.h>
#include <fcntl.h>
#include <gbm.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <xf86drm.h>

static GLuint
compile(GLenum type, const char *source)
{
	GLuint shader = glCreateShader(type);
	GLint ok;
	char log[1024];

	glShaderSource(shader, 1, &source, NULL);
	glCompileShader(shader);
	glGetShaderiv(shader, GL_COMPILE_STATUS, &ok);
	if (!ok) {
		glGetShaderInfoLog(shader, sizeof(log), NULL, log);
		errx(1, "shader compilation failed: %s", log);
	}
	return (shader);
}

int
main(int argc, char **argv)
{
	const EGLint config_attrs[] = { EGL_RENDERABLE_TYPE, EGL_OPENGL_ES3_BIT,
	    EGL_SURFACE_TYPE, 0, EGL_NONE };
	const EGLint ctx_attrs[] = { EGL_CONTEXT_CLIENT_VERSION, 3, EGL_NONE };
	const char *vert = "#version 300 es\n"
	    "void main(){ vec2 p=vec2((gl_VertexID<<1)&2,gl_VertexID&2);"
	    "gl_Position=vec4(p*2.-1.,0.,1.); }";
	const char *frag = "#version 300 es\nprecision highp float; out vec4 c;"
	    "void main(){ c=vec4(gl_FragCoord.x<4.?1.:0.,"
	    "gl_FragCoord.y<4.?1.:0.,1.,1.); }";
	unsigned char pixels[8][8][4];
	GLuint fb, tex, program;
	GLint ok;
	EGLint count;
	EGLConfig config;
	drmDevicePtr device;
	char log[1024];

	if (argc != 2)
		errx(2, "usage: %s /dev/dri/renderD128", argv[0]);
	int fd = open(argv[1], O_RDWR | O_CLOEXEC);
	if (fd == -1)
		err(1, "%s", argv[1]);
	if (drmGetNodeTypeFromFd(fd) != DRM_NODE_RENDER ||
	    drmGetDevice2(fd, 0, &device) != 0)
		errx(1, "expected a DRM render node");
	if (device->bustype != DRM_BUS_PCI || device->deviceinfo.pci == NULL ||
	    device->deviceinfo.pci->vendor_id != 0x8086 ||
	    device->deviceinfo.pci->device_id != 0x64a0)
		errx(1, "render node does not belong to the target GPU");
	drmFreeDevice(&device);
	drmVersionPtr version = drmGetVersion(fd);
	if (version == NULL || strcmp(version->name, "xe") != 0)
		errx(1, "expected the xe kernel driver");
	drmFreeVersion(version);
	struct gbm_device *gbm = gbm_create_device(fd);
	if (gbm == NULL)
		errx(1, "GBM device creation failed");
	EGLDisplay dpy = eglGetPlatformDisplay(EGL_PLATFORM_GBM_KHR, gbm, NULL);
	if (!eglInitialize(dpy, NULL, NULL) || !eglBindAPI(EGL_OPENGL_ES_API) ||
	    !eglChooseConfig(dpy, config_attrs, &config, 1, &count) || count != 1)
		errx(1, "EGL configuration failed (0x%x)", eglGetError());
	EGLContext ctx = eglCreateContext(dpy, config, EGL_NO_CONTEXT, ctx_attrs);
	if (ctx == EGL_NO_CONTEXT || !eglMakeCurrent(dpy, EGL_NO_SURFACE, EGL_NO_SURFACE, ctx))
		errx(1, "EGL context failed (0x%x)", eglGetError());
	const char *renderer = (const char *)glGetString(GL_RENDERER);
	if (renderer == NULL || strstr(renderer, "Intel") == NULL)
		errx(1, "expected an Intel hardware renderer, got %s", renderer ? renderer : "(null)");
	glGenTextures(1, &tex);
	glBindTexture(GL_TEXTURE_2D, tex);
	glTexStorage2D(GL_TEXTURE_2D, 1, GL_RGBA8, 8, 8);
	glGenFramebuffers(1, &fb);
	glBindFramebuffer(GL_FRAMEBUFFER, fb);
	glFramebufferTexture2D(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_TEXTURE_2D, tex, 0);
	if (glCheckFramebufferStatus(GL_FRAMEBUFFER) != GL_FRAMEBUFFER_COMPLETE)
		errx(1, "incomplete framebuffer");
	program = glCreateProgram();
	glAttachShader(program, compile(GL_VERTEX_SHADER, vert));
	glAttachShader(program, compile(GL_FRAGMENT_SHADER, frag));
	glLinkProgram(program);
	glGetProgramiv(program, GL_LINK_STATUS, &ok);
	if (!ok) {
		glGetProgramInfoLog(program, sizeof(log), NULL, log);
		errx(1, "program link failed: %s", log);
	}
	glUseProgram(program);
	glViewport(0, 0, 8, 8);
	glDrawArrays(GL_TRIANGLES, 0, 3);
	glReadPixels(0, 0, 8, 8, GL_RGBA, GL_UNSIGNED_BYTE, pixels);
	if (glGetError() != GL_NO_ERROR)
		errx(1, "draw or readback failed");
	for (int y = 0; y < 8; y++)
		for (int x = 0; x < 8; x++) {
			unsigned char expected[] = { x < 4 ? 255 : 0, y < 4 ? 255 : 0, 255, 255 };
			if (memcmp(pixels[y][x], expected, sizeof(expected)) != 0)
				errx(1, "incorrect pixel at (%d,%d)", x, y);
		}
	printf("PASS: %s on %s, all 64 pixels verified\n", renderer, argv[1]);
	eglMakeCurrent(dpy, EGL_NO_SURFACE, EGL_NO_SURFACE, EGL_NO_CONTEXT);
	eglDestroyContext(dpy, ctx);
	eglTerminate(dpy);
	gbm_device_destroy(gbm);
	close(fd);
	return (0);
}
