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

func returnCStringToJava(env *C.JNIEnv, val string) C.jstring {
	cs := C.CString(val)
	defer C.free(unsafe.Pointer(cs))
	return C.ramerCToJstr(env, cs)
}

//export Java_org_ramer_client_RamerNative_startTunnel
func Java_org_ramer_client_RamerNative_startTunnel(env *C.JNIEnv, cls C.jclass, tunFd C.jint, profileJ C.jstring) (out C.jstring) {
	defer func() {
		if r := recover(); r != nil {
			out = returnCStringToJava(env, "native core panic recovered during start")
		}
	}()
	cStr := C.ramerJstrToC(env, profileJ)
	profileJSON := ""
	if cStr != nil {
		profileJSON = C.GoString(cStr)
		C.ramerReleaseJstr(env, profileJ, cStr)
	}
	if err := transport.StartTunnel(int64(tunFd), profileJSON); err != nil {
		return returnCStringToJava(env, err.Error())
	}
	return returnCStringToJava(env, "")
}

//export Java_org_ramer_client_RamerNative_stopTunnel
func Java_org_ramer_client_RamerNative_stopTunnel(env *C.JNIEnv, cls C.jclass) {
	defer func() {
		_ = recover()
	}()
	transport.StopTunnel()
}

//export Java_org_ramer_client_RamerNative_getStatsJson
func Java_org_ramer_client_RamerNative_getStatsJson(env *C.JNIEnv, cls C.jclass) (out C.jstring) {
	defer func() {
		if r := recover(); r != nil {
			out = returnCStringToJava(env, `{"running":false,"connect_state":"idle"}`)
		}
	}()
	return returnCStringToJava(env, transport.GetStatsJSON())
}

//export Java_org_ramer_client_RamerNative_registerWarp
func Java_org_ramer_client_RamerNative_registerWarp(env *C.JNIEnv, cls C.jclass) (out C.jstring) {
	defer func() {
		if r := recover(); r != nil {
			out = returnCStringToJava(env, `{"registration_ok":false,"status_note":"native panic recovered"}`)
		}
	}()
	return returnCStringToJava(env, transport.RegisterWarpAccountJSON())
}

//export Java_org_ramer_client_RamerNative_testProxyDelay
func Java_org_ramer_client_RamerNative_testProxyDelay(env *C.JNIEnv, cls C.jclass, profileJ C.jstring) (out C.jstring) {
	defer func() {
		if r := recover(); r != nil {
			out = returnCStringToJava(env, `{"ok":false,"delay_ms":-1,"error":"panic recovered"}`)
		}
	}()
	cStr := C.ramerJstrToC(env, profileJ)
	profileJSON := ""
	if cStr != nil {
		profileJSON = C.GoString(cStr)
		C.ramerReleaseJstr(env, profileJ, cStr)
	}
	return returnCStringToJava(env, transport.TestProxyDelayJSON(profileJSON))
}

//export Java_org_ramer_client_RamerNative_version
func Java_org_ramer_client_RamerNative_version(env *C.JNIEnv, cls C.jclass) (out C.jstring) {
	defer func() {
		if r := recover(); r != nil {
			out = returnCStringToJava(env, "3.1.1")
		}
	}()
	return returnCStringToJava(env, "3.1.1")
}

func main() {}
