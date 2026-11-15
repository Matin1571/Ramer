package main

/*
#include <jni.h>
#include <stdlib.h>

static const char* ramerJstrToC(JNIEnv* env, jstring s) {
    if (s == NULL) return NULL;
    return (*env)->GetStringUTFChars(env, s, NULL);
}

static void ramerReleaseJstr(JNIEnv* env, jstring s, const char* c) {
    if (s != NULL && c != NULL) {
        (*env)->ReleaseStringUTFChars(env, s, c);
    }
}

static jstring ramerCToJstr(JNIEnv* env, const char* c) {
    return (*env)->NewStringUTF(env, c != NULL ? c : "");
}
*/
import "C"
import (
	"unsafe"

	"github.com/ramer-net/ramer-core/transport"
)

//export Java_org_ramer_client_RamerNative_startTunnel
func Java_org_ramer_client_RamerNative_startTunnel(env *C.JNIEnv, cls C.jclass, tunFd C.jint, profileJ C.jstring) C.jstring {
	cStr := C.ramerJstrToC(env, profileJ)
	profileJSON := ""
	if cStr != nil {
		profileJSON = C.GoString(cStr)
		C.ramerReleaseJstr(env, profileJ, cStr)
	}
	if err := transport.StartTunnel(int64(tunFd), profileJSON); err != nil {
		errC := C.CString(err.Error())
		defer C.free(unsafe.Pointer(errC))
		return C.ramerCToJstr(env, errC)
	}
	empty := C.CString("")
	defer C.free(unsafe.Pointer(empty))
	return C.ramerCToJstr(env, empty)
}

//export Java_org_ramer_client_RamerNative_stopTunnel
func Java_org_ramer_client_RamerNative_stopTunnel(env *C.JNIEnv, cls C.jclass) {
	transport.StopTunnel()
}

//export Java_org_ramer_client_RamerNative_getStatsJson
func Java_org_ramer_client_RamerNative_getStatsJson(env *C.JNIEnv, cls C.jclass) C.jstring {
	statsC := C.CString(transport.GetStatsJSON())
	defer C.free(unsafe.Pointer(statsC))
	return C.ramerCToJstr(env, statsC)
}

//export Java_org_ramer_client_RamerNative_registerWarp
func Java_org_ramer_client_RamerNative_registerWarp(env *C.JNIEnv, cls C.jclass) C.jstring {
	resC := C.CString(transport.RegisterWarpAccountJSON())
	defer C.free(unsafe.Pointer(resC))
	return C.ramerCToJstr(env, resC)
}

//export Java_org_ramer_client_RamerNative_testProxyDelay
func Java_org_ramer_client_RamerNative_testProxyDelay(env *C.JNIEnv, cls C.jclass, profileJ C.jstring) C.jstring {
	cStr := C.ramerJstrToC(env, profileJ)
	profileJSON := ""
	if cStr != nil {
		profileJSON = C.GoString(cStr)
		C.ramerReleaseJstr(env, profileJ, cStr)
	}
	resC := C.CString(transport.TestProxyDelayJSON(profileJSON))
	defer C.free(unsafe.Pointer(resC))
	return C.ramerCToJstr(env, resC)
}

//export Java_org_ramer_client_RamerNative_version
func Java_org_ramer_client_RamerNative_version(env *C.JNIEnv, cls C.jclass) C.jstring {
	verC := C.CString("3.1.0")
	defer C.free(unsafe.Pointer(verC))
	return C.ramerCToJstr(env, verC)
}

func main() {}
