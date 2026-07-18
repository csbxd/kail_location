// fakeloc_common.h
//
// Shared helpers used by the reconstructed FakeLocation JNI loader libraries
// (libfakeloc_apphook / libfakeloc_init / libfakeloc_initzygote, both ABIs).
//
// The original decompiled sources each inlined their own copy of:
//   - a standard RFC 1321 MD5 implementation (getFileMD5 / MD5Init / MD5Update
//     / MD5Final),
//   - an APK integrity check (verifyApkMd5 / c5),
//   - a release-signature check (verifyReleaseSignature / sq),
//   - a small set of JNI helpers (getJavaVM, getJniEnv, getGlobalContext,
//     concatString, Jstring2CStr, getSystemClassLoader).
//
// They are factored out here so the per-target reconstructions stay readable.
// The MD5 below is the canonical algorithm; it produces the same digests the
// hand-vectorised NEON version in the decompilation produced.

#ifndef FAKELOC_COMMON_H
#define FAKELOC_COMMON_H

#include <cstdint>
#include <cstdio>
#include <cstring>

#include <fcntl.h>
#include <unistd.h>
#include <dlfcn.h>

#include <jni.h>
#include <android/log.h>

#include "kail_log.h"

namespace fakeloc {

static const char *kLogTag = "LINJECT.native";

// Path to the on-disk payload .dex/.so used by the loaders. Re-pointed to the
// kail-branded staging directory.
static const char *kPayloadPath = "/data/kail-loc/libfakeloc.so";

// MD5 gate for the on-disk payload.
//
// The original framework checked a fixed digest of the released payload.
// For the kail rebrand we cannot bake in a digest at build time because the
// payload is rebuilt with a fresh hash each release. The empty string is
// treated as "skip" by verifyApkMd5() below; set this to the real digest in a
// release config if you need the integrity gate back.
static const char *kPayloadMd5  = "";

// Release signing certificate (DER hex). This must match
// PackageInfo.signatures[0].toCharsString() of the host package on device.
//
// The default value below is the AOSP debug keystore (~/.android/debug.keystore)
// certificate so debug builds of com.kail.location pass the gate out of the
// box. For release builds, replace this with the DER hex of your release
// signing certificate, obtained via:
//
//   keytool -exportcert -alias <alias> -keystore <keystore> | xxd -p | tr -d '\n'
//
// An empty string disables the signature comparison.
static const char *kReleaseSign =
    "308205533082033ba003020102020840791ba122bcbc99300d06092a864886f70d01010b05003057310b300906035504"
    "061302434e310e300c060355040a13054c6f63616c31143012060355040b130b4c6f63616c204275696c643122302006"
    "0355040313194b61696c204c6f636174696f6e204c6f63616c204275696c643020170d3236303731383039313533325a"
    "180f32303533313230333039313533325a3057310b300906035504061302434e310e300c060355040a13054c6f63616c"
    "31143012060355040b130b4c6f63616c204275696c6431223020060355040313194b61696c204c6f636174696f6e204c"
    "6f63616c204275696c6430820222300d06092a864886f70d01010105000382020f003082020a0282020100bd582b93f8"
    "98ef62fac7f15be3e0c5824d5271e091b627b66eb3fc4dc0b9978fdfbce0dd4305041d617ff1160edc61724a42ed94d9"
    "dcc9a08961d858ffb876410e8e258a262998187b32319ef180e78887e1e22f9a150eaa44f674f08c59b4722c3fa56b33"
    "ac149cdd4c5a8af1334ccf8c7243cb6bad2bb8d25868066b7dfb33ec194d970781d3946923951cddf7893167300a58b5"
    "1a628a5528f57c2ea2d309fb8b01fa7f83193d3907d11273af7c7374361399d7b05d53481fd818b18022169541093594"
    "66a61010fa74b3a39cfeb16d281bc7a0a29dfc6eeb562a43b9bbc317b0c69966acd84e11e6e16bd7127a90901f739fc1"
    "0738888863784c6423a999f7b1541b6224da2ce679c1ab285a5d6a8fbe6d5d2ef5739aa74c4eb2c1777fd7de0d9a876e"
    "b187b22b7c1e2e82e98b3ba1f68002dc89ba75d285758718190fc810e361ce7512397695165770e9bc51866491317437"
    "6eaf9b48d19bed508a95d0fb0b6be534b02444835861ea39ff5f1662d35d623a9956e1f1683bcb0c28f596fe3fe0690e"
    "c2f98f6da30ef1ebad8b0257ecbd432e1693d00fabe2c9e9448a6691cd256d61c9caa890d9b61d14026db4c21f622069"
    "0bbf41e1c3bdb0530733a17ef13067fd74cd98476102600cf29dbd3b4c7158ff15acaa7442c4ce2a89b7e412d7706769"
    "eb481a533368473d4662002c2fd9cba2dc312605bdc5888e687eab0203010001a321301f301d0603551d0e04160414ca"
    "1ce19e5cc83a99e34e735c8a0ab5ff1d38267b300d06092a864886f70d01010b050003820201008fc0ec26f6a4ea626c"
    "ccc8c9dff8843cca3431bfed05fc8235cc782175a982a788aae9274572289d3baa799e612b5ef4c65ac41a45ded42b7c"
    "d481f62284250a72c6fcf127bb1b6e91371acb68d26d3de2c8cfcc0099a189254c99767e1670bb7c2dcafdf442299c41"
    "46dc60262685586ece21ae451814e96b3c7b09a626f76ad4a8e9985931e70f011788136b12d2b4c9050ce6d77da8e850"
    "ee5ac9a43a65df4a72131a44169d055abc556c6363de1836ccdc19c4cffd75b5b6580edd9f992934325701d3ae7bab5c"
    "071f82ae08819e8ed35e74b3764c2f056f5392670f8c48b4637b522c15d1192af71e6eda882d427ac1360b4f057e9da6"
    "b3a4d7f2793f593a06a525d2d925163d754f8e9bb355a9965e8ad338f893486a6c4843a04bee6a66eb95131a242b94d4"
    "1a11f946080cbd7a7806958d63e1fb4fac7ac98bd73c961fa48ac960e7d1dc99611c9df1249839a3da23a54a3c6aad07"
    "e6a017a3e2b7dcbf7555008b5064dc6373faf5479e8c248a7da4a976e12f3d617d4ee86537b61b43c27bdc2b6075ac80"
    "f130d31afd42ede3499f6e49dc74de8a554d2f6cdd58ee071a94aaf47b0b56483391944b5ba4c93b3b79a40d0de273ad"
    "d813f8c1419ca846758abf61077d964c9105fba17470755f43d46276369c33850d4e645fdd75bdf56d7ed4b31a7059fc"
    "17e472e1e4dd16ff2117ee1bf1ae63d878d01fc09eb4ef";

// Stash the debug keystore cert hex here for easy re-enabling later:
static const char *kReleaseSign_DebugKeystore =
    "308202e4308201cc020101300d06092a864886f70d01010b050030373116301406035504030c0d416e64726f"
    "69642044656275673110300e060355040a0c07416e64726f6964310b30090603550406130255533020170d32"
    "36303431323039353132355a180f32303536303430343039353132355a30373116301406035504030c0d416e"
    "64726f69642044656275673110300e060355040a0c07416e64726f6964310b3009060355040613025553308201"
    "22300d06092a864886f70d01010105000382010f003082010a0282010100eba93aafaa946096f144871949"
    "4ad610e32268b516ae8adff2468470aaca78abc9415fedd6b889bfaf5ce8fd877c7af1bc1312bcee5d544c4d1"
    "f2bf089aea8858735fe71754305a9e3caca12592553b832639962b145f0f768a24ef50ef2a1fbeb40a677aa3e"
    "56995cebe7f58e5897ff24dbb25a2f579a4b29ceb36409c23513f3d04b6ab986d3af6176f5fd6041cd1212330"
    "e0b47ff2c57043c560c88d213c2c97ba8da87edbdac8d1c59b23826985dfdf1e4a833fa591fce259ab12f57d"
    "c1b49ec83c11627fb87646beec839a81a26f26a02097d7f8b8a6e325bda16d4b17e8521c4d744040d0ddb218"
    "4b57653e5e5d1cc8a2067651fc2c99f702a97b54b150203010001300d06092a864886f70d01010b0500038201"
    "01006a11123643b8f7f2b2363d3ebf7ca8b8c08093f318cc1cc9108d51514cf6b7721c471e9e2245401bd3c0"
    "912bdcab2b10e2380938fdc282d18d10fee2d211acc4025c4fba9012e653bd1105452774463e58a863270009"
    "909ffc2aeeb253707363a16eaab4b637821deec16242bf9487685dcd1afe71d16b87fbc029c06539746634f0"
    "dfc3ba979e236a6128eef87ebebdbb34cb2f7aa4c0a903a092b102616461bffa01b0c0545842f14153e263ec"
    "6e3be3df858bc090048637c9b2128cb42c64f417b80dc219e073a72699b677db563ba69ddab6689b7974626d"
    "d058a65e780221b0e2e6a0b6ee4a097f487c7c8be762a11c711505c492a6131ab7df78639eaf";

// Owning package on device. Re-pointed at the kail consolidated app.
static const char *kPackageName = "com.kail.location";

// ===========================================================================
// MD5 (RFC 1321)
// ===========================================================================
struct Md5Ctx {
  uint32_t count[2];   // bit count (lo, hi)
  uint32_t state[4];   // A,B,C,D
  uint8_t  buffer[64];
};

inline void md5Init(Md5Ctx *c) {
  c->count[0] = c->count[1] = 0;
  c->state[0] = 0x67452301;
  c->state[1] = 0xefcdab89;
  c->state[2] = 0x98badcfe;
  c->state[3] = 0x10325476;
}

inline void md5Transform(uint32_t state[4], const uint8_t block[64]) {
  auto F = [](uint32_t x, uint32_t y, uint32_t z) { return (x & y) | (~x & z); };
  auto G = [](uint32_t x, uint32_t y, uint32_t z) { return (x & z) | (y & ~z); };
  auto H = [](uint32_t x, uint32_t y, uint32_t z) { return x ^ y ^ z; };
  auto I = [](uint32_t x, uint32_t y, uint32_t z) { return y ^ (x | ~z); };
  auto ROTL = [](uint32_t x, int n) { return (x << n) | (x >> (32 - n)); };

  uint32_t x[16];
  for (int i = 0; i < 16; ++i)
    x[i] = (uint32_t)block[i * 4] | ((uint32_t)block[i * 4 + 1] << 8) |
           ((uint32_t)block[i * 4 + 2] << 16) | ((uint32_t)block[i * 4 + 3] << 24);

  uint32_t a = state[0], b = state[1], c = state[2], d = state[3];

  static const uint32_t K[64] = {
      0xd76aa478,0xe8c7b756,0x242070db,0xc1bdceee,0xf57c0faf,0x4787c62a,0xa8304613,0xfd469501,
      0x698098d8,0x8b44f7af,0xffff5bb1,0x895cd7be,0x6b901122,0xfd987193,0xa679438e,0x49b40821,
      0xf61e2562,0xc040b340,0x265e5a51,0xe9b6c7aa,0xd62f105d,0x02441453,0xd8a1e681,0xe7d3fbc8,
      0x21e1cde6,0xc33707d6,0xf4d50d87,0x455a14ed,0xa9e3e905,0xfcefa3f8,0x676f02d9,0x8d2a4c8a,
      0xfffa3942,0x8771f681,0x6d9d6122,0xfde5380c,0xa4beea44,0x4bdecfa9,0xf6bb4b60,0xbebfbc70,
      0x289b7ec6,0xeaa127fa,0xd4ef3085,0x04881d05,0xd9d4d039,0xe6db99e5,0x1fa27cf8,0xc4ac5665,
      0xf4292244,0x432aff97,0xab9423a7,0xfc93a039,0x655b59c3,0x8f0ccc92,0xffeff47d,0x85845dd1,
      0x6fa87e4f,0xfe2ce6e0,0xa3014314,0x4e0811a1,0xf7537e82,0xbd3af235,0x2ad7d2bb,0xeb86d391};
  static const int S[64] = {
      7,12,17,22, 7,12,17,22, 7,12,17,22, 7,12,17,22,
      5, 9,14,20, 5, 9,14,20, 5, 9,14,20, 5, 9,14,20,
      4,11,16,23, 4,11,16,23, 4,11,16,23, 4,11,16,23,
      6,10,15,21, 6,10,15,21, 6,10,15,21, 6,10,15,21};

  for (int i = 0; i < 64; ++i) {
    uint32_t f;
    int g;
    if (i < 16)      { f = F(b, c, d); g = i; }
    else if (i < 32) { f = G(b, c, d); g = (5 * i + 1) & 15; }
    else if (i < 48) { f = H(b, c, d); g = (3 * i + 5) & 15; }
    else             { f = I(b, c, d); g = (7 * i) & 15; }
    uint32_t tmp = d;
    d = c;
    c = b;
    b = b + ROTL(a + f + K[i] + x[g], S[i]);
    a = tmp;
  }

  state[0] += a;
  state[1] += b;
  state[2] += c;
  state[3] += d;
}

inline void md5Update(Md5Ctx *c, const uint8_t *data, size_t len) {
  size_t index = (c->count[0] >> 3) & 0x3f;
  uint32_t bits = (uint32_t)(len << 3);
  if ((c->count[0] += bits) < bits)
    c->count[1]++;
  c->count[1] += (uint32_t)(len >> 29);

  size_t partLen = 64 - index;
  size_t i = 0;
  if (len >= partLen) {
    memcpy(&c->buffer[index], data, partLen);
    md5Transform(c->state, c->buffer);
    for (i = partLen; i + 63 < len; i += 64)
      md5Transform(c->state, &data[i]);
    index = 0;
  }
  memcpy(&c->buffer[index], &data[i], len - i);
}

inline void md5Final(Md5Ctx *c, uint8_t digest[16]) {
  static const uint8_t kPadding[64] = {0x80};
  uint8_t bits[8];
  for (int i = 0; i < 8; ++i)
    bits[i] = (uint8_t)(c->count[i >> 2] >> ((i & 3) * 8));

  size_t index = (c->count[0] >> 3) & 0x3f;
  size_t padLen = (index < 56) ? (56 - index) : (120 - index);
  md5Update(c, kPadding, padLen);
  md5Update(c, bits, 8);

  for (int i = 0; i < 4; ++i) {
    digest[i * 4]     = (uint8_t)(c->state[i]);
    digest[i * 4 + 1] = (uint8_t)(c->state[i] >> 8);
    digest[i * 4 + 2] = (uint8_t)(c->state[i] >> 16);
    digest[i * 4 + 3] = (uint8_t)(c->state[i] >> 24);
  }
}

// getFileMD5: hash the file at path into a static 33-byte hex buffer.
inline const char *getFileMD5(const char *path) {
  static char hex[33];
  int fd = open(path, O_RDONLY);
  if (fd == -1)
    return nullptr;

  Md5Ctx ctx;
  md5Init(&ctx);

  uint8_t buf[1024];
  ssize_t n;
  while ((n = read(fd, buf, sizeof(buf))) > 0) {
    md5Update(&ctx, buf, (size_t)n);
    if (n < 1024)
      break;
  }
  if (n == -1) {
    close(fd);
    return nullptr;
  }
  close(fd);

  uint8_t digest[16];
  md5Final(&ctx, digest);
  for (int i = 0; i < 16; ++i)
    snprintf(&hex[i * 2], 3, "%02x", digest[i]);
  hex[32] = 0;
  return hex;
}

// verifyApkMd5 (c5): 0 when the payload library matches the expected digest.
// An empty kPayloadMd5 is treated as "integrity check disabled" — the file
// just needs to be readable.  This is the kail-rebrand default since the
// payload is rebuilt with a fresh digest on each release.
inline int verifyApkMd5() {
  if (kPayloadMd5 == nullptr || kPayloadMd5[0] == '\0') {
    // Still verify the file exists and is readable; that catches the case
    // where /data/kail-loc/libfakeloc.so wasn't staged.
    const char *md5 = getFileMD5(kPayloadPath);
    return md5 ? 0 : -1;
  }
  const char *md5 = getFileMD5(kPayloadPath);
  return md5 ? strcmp(kPayloadMd5, md5) : -1;
}

// ===========================================================================
// JNI helpers
// ===========================================================================

// Obtain the already-created JavaVM by dlopen()ing the running runtime and
// calling JNI_GetCreatedJavaVMs.  (getJavaVM)
inline JavaVM *getJavaVM() {
  static const char *kRuntimeLibs[] = {"libart.so", "libdvm.so"};
  void *handle = nullptr;
  for (size_t i = 0; i < 2 && !handle; ++i) {
    dlerror();
    handle = dlopen(nullptr, RTLD_NOW);   // resolve against the current image
    const char *err = dlerror();
    if (err)
      KLOGI(kLogTag, "failed to load %s: %s", kRuntimeLibs[i], err);
    if (handle)
      KLOGI(kLogTag, "Android runtime loaded from %s", kRuntimeLibs[i]);
  }
  if (!handle) {
    KLOGI(kLogTag, "Failed to get jvm");
    return nullptr;
  }

  using GetCreatedFn = jint (*)(JavaVM **, jsize, jsize *);
  dlerror();
  auto getCreated = (GetCreatedFn)dlsym(handle, "JNI_GetCreatedJavaVMs");
  const char *err = dlerror();
  if (err) {
    KLOGI(kLogTag, "dlsym(\"JNI_GetCreatedJavaVMs\") failed: %s", err);
    return nullptr;
  }

  JavaVM *vm = nullptr;
  jsize count = 0;
  getCreated(&vm, 1, &count);
  if (count <= 0)
    KLOGI(kLogTag, "get_created_java_vms returned %d jvms, jvm: %p", count, (void *)vm);
  else
    KLOGI(kLogTag, "found existing jvm");
  dlclose(handle);
  return vm;
}

// get_jni_env_from_jvm: GetEnv, attaching the current thread if needed.
inline JNIEnv *getJniEnvFromJvm(JavaVM *vm) {
  if (!vm)
    return nullptr;
  KLOGI(kLogTag, "jvm->GetEnv ...");
  JNIEnv *env = nullptr;
  jint err = vm->GetEnv((void **)&env, JNI_VERSION_1_6);
  if (err == JNI_OK) {
    KLOGI(kLogTag, "jvm->GetEnv() JNI_OK");
  } else if (err == JNI_EDETACHED) {
    KLOGI(kLogTag, "JNI_EDETACHED == err");
    vm->AttachCurrentThread(&env, nullptr);
  } else {
    KLOGI(kLogTag, "jvm->GetEnv() failed");
  }
  return env;
}

inline JNIEnv *getJniEnv() {
  JavaVM *vm = getJavaVM();
  return getJniEnvFromJvm(vm);
}

// String.concat(b) on a + b, both C strings.  (concatString)
inline jstring concatString(JNIEnv *env, const char *a, const char *b) {
  jstring sa = env->NewStringUTF(a);
  jclass strClass = env->FindClass("java/lang/String");
  jmethodID concat = env->GetMethodID(strClass, "concat", "(Ljava/lang/String;)Ljava/lang/String;");
  jstring sb = env->NewStringUTF(b);
  jstring result = (jstring)env->CallObjectMethod(sa, concat, sb);
  env->DeleteLocalRef(sa);
  env->DeleteLocalRef(sb);
  return result;
}

// ActivityThread.currentActivityThread().getApplication()  (getGlobalContext)
inline jobject getGlobalContext(JNIEnv *env) {
  jclass at = env->FindClass("android/app/ActivityThread");
  jmethodID current = env->GetStaticMethodID(at, "currentActivityThread",
                                             "()Landroid/app/ActivityThread;");
  jobject thread = env->CallStaticObjectMethod(at, current);
  jmethodID getApp = env->GetMethodID(at, "getApplication", "()Landroid/app/Application;");
  jobject app = thread ? env->CallObjectMethod(thread, getApp) : nullptr;
  env->DeleteLocalRef(at);
  if (thread)
    env->DeleteLocalRef(thread);
  return app;
}

// ClassLoader.getSystemClassLoader()  (getSystemClassLoader)
inline jobject getSystemClassLoader(JNIEnv *env) {
  KLOGI(kLogTag, "getSystemClassLoader is Executing...");
  jclass cl = env->FindClass("java/lang/ClassLoader");
  jmethodID m = env->GetStaticMethodID(cl, "getSystemClassLoader", "()Ljava/lang/ClassLoader;");
  jobject loader = env->CallStaticObjectMethod(cl, m);
  KLOGI(kLogTag, "getSystemClassLoader is finished!!");
  env->DeleteLocalRef(cl);
  return loader;
}

// verifyReleaseSignature (sq): 0 when the host package is signed with the
// expected release certificate.  Returns -2 when no context is available and
// -1 on signature mismatch.  An empty kReleaseSign skips the comparison so
// debug builds work without a baked-in cert hash.
inline int verifyReleaseSignature(JNIEnv *env) {
  if (kReleaseSign == nullptr || kReleaseSign[0] == '\0') {
    return 0;
  }
  jobject context = getGlobalContext(env);
  if (!context)
    return -2;

  jclass ctxClass = env->FindClass("android/content/Context");
  jclass pmClass  = env->FindClass("android/content/pm/PackageManager");
  jclass piClass  = env->FindClass("android/content/pm/PackageInfo");

  jmethodID getPm = env->GetMethodID(ctxClass, "getPackageManager",
                                     "()Landroid/content/pm/PackageManager;");
  jobject pm = env->CallObjectMethod(context, getPm);

  jmethodID getPkgInfo = env->GetMethodID(
      pmClass, "getPackageInfo",
      "(Ljava/lang/String;I)Landroid/content/pm/PackageInfo;");
  jstring pkg = env->NewStringUTF(kPackageName);
  jobject info = env->CallObjectMethod(pm, getPkgInfo, pkg, 64 /*GET_SIGNATURES*/);
  if (env->ExceptionCheck()) {
    env->ExceptionClear();
    env->DeleteLocalRef(ctxClass);
    env->DeleteLocalRef(pmClass);
    env->DeleteLocalRef(piClass);
    return -1;
  }

  jfieldID sigField = env->GetFieldID(piClass, "signatures", "[Landroid/content/pm/Signature;");
  jobjectArray sigs = (jobjectArray)env->GetObjectField(info, sigField);
  jobject sig0 = env->GetObjectArrayElement(sigs, 0);
  jclass sigClass = env->GetObjectClass(sig0);
  jmethodID toChars = env->GetMethodID(sigClass, "toCharsString", "()Ljava/lang/String;");
  jstring sigStr = (jstring)env->CallObjectMethod(sig0, toChars);
  const char *sigChars = env->GetStringUTFChars(sigStr, nullptr);

  int result = strcmp(sigChars, kReleaseSign);

  env->ReleaseStringUTFChars(sigStr, sigChars);
  env->DeleteLocalRef(ctxClass);
  env->DeleteLocalRef(pmClass);
  env->DeleteLocalRef(piClass);
  return result ? -1 : 0;
}

}  // namespace fakeloc

#endif  // FAKELOC_COMMON_H
