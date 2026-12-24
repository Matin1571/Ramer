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

static jstring ramerCToJstrUTF16(JNIEnv* env, const jchar* chars, jsize len) {
    if (chars == NULL || len <= 0) {
        jchar empty = 0;
        return (*env)->NewString(env, &empty, 0);
    }
    return (*env)->NewString(env, chars, len);
}
*/
import "C"
import (
	"strings"
	"unicode/utf16"
	"unsafe"

	"github.com/ramer-net/ramer-core/transport"
)

func returnCStringToJava(env *C.JNIEnv, val string) C.jstring {
	if env == nil {
		var zero C.jstring
		return zero
	}
	clean := strings.ToValidUTF8(val, "\uFFFD")
	u16 := utf16.Encode([]rune(clean))
	if len(u16) == 0 {
		return C.ramerCToJstrUTF16(env, nil, 0)
	}
	buf := C.malloc(C.size_t(len(u16) * 2))
	if buf == nil {
		return C.ramerCToJstrUTF16(env, nil, 0)
	}
	defer C.free(buf)
	dst := unsafe.Slice((*uint16)(buf), len(u16))
	copy(dst, u16)
	return C.ramerCToJstrUTF16(env, (*C.jchar)(buf), C.jsize(len(u16)))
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

//export Java_org_ramer_client_RamerNative_scanWarpEndpoints
func Java_org_ramer_client_RamerNative_scanWarpEndpoints(env *C.JNIEnv, cls C.jclass, privJ C.jstring, peerPubJ C.jstring, deepJ C.jboolean) (out C.jstring) {
	defer func() {
		if r := recover(); r != nil {
			out = returnCStringToJava(env, `{"ok":false,"endpoints":[],"error":"native panic recovered"}`)
		}
	}()
	privC := C.ramerJstrToC(env, privJ)
	privStr := ""
	if privC != nil {
		privStr = C.GoString(privC)
		C.ramerReleaseJstr(env, privJ, privC)
	}
	peerC := C.ramerJstrToC(env, peerPubJ)
	peerStr := ""
	if peerC != nil {
		peerStr = C.GoString(peerC)
		C.ramerReleaseJstr(env, peerPubJ, peerC)
	}
	return returnCStringToJava(env, transport.ScanWarpEndpointsDeepJSON(privStr, peerStr, deepJ != 0))
}

//export Java_org_ramer_client_RamerNative_scanWarpEndpointsWithMode
func Java_org_ramer_client_RamerNative_scanWarpEndpointsWithMode(env *C.JNIEnv, cls C.jclass, privJ C.jstring, peerPubJ C.jstring, deepJ C.jboolean, ipModeJ C.jstring) (out C.jstring) {
	defer func() {
		if r := recover(); r != nil {
			out = returnCStringToJava(env, `{"ok":false,"endpoints":[],"error":"native panic recovered"}`)
		}
	}()
	privC := C.ramerJstrToC(env, privJ)
	privStr := ""
	if privC != nil {
		privStr = C.GoString(privC)
		C.ramerReleaseJstr(env, privJ, privC)
	}
	peerC := C.ramerJstrToC(env, peerPubJ)
	peerStr := ""
	if peerC != nil {
		peerStr = C.GoString(peerC)
		C.ramerReleaseJstr(env, peerPubJ, peerC)
	}
	modeC := C.ramerJstrToC(env, ipModeJ)
	modeStr := "all"
	if modeC != nil {
		modeStr = C.GoString(modeC)
		C.ramerReleaseJstr(env, ipModeJ, modeC)
	}
	return returnCStringToJava(env, transport.ScanWarpEndpointsWithModeJSON(privStr, peerStr, deepJ != 0, modeStr))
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

//export Java_org_ramer_client_RamerNative_scanPsiphonCdn
func Java_org_ramer_client_RamerNative_scanPsiphonCdn(env *C.JNIEnv, cls C.jclass, providerJ C.jstring, sniJ C.jstring, deepJ C.jboolean) (out C.jstring) {
	defer func() {
		if r := recover(); r != nil {
			out = returnCStringToJava(env, `{"ok":false,"endpoints":[],"error":"native panic recovered"}`)
		}
	}()
	provC := C.ramerJstrToC(env, providerJ)
	provStr := ""
	if provC != nil {
		provStr = C.GoString(provC)
		C.ramerReleaseJstr(env, providerJ, provC)
	}
	sniC := C.ramerJstrToC(env, sniJ)
	sniStr := ""
	if sniC != nil {
		sniStr = C.GoString(sniC)
		C.ramerReleaseJstr(env, sniJ, sniC)
	}
	return returnCStringToJava(env, transport.ScanPsiphonCdnDeepJSON(provStr, sniStr, deepJ != 0))
}

//export Java_org_ramer_client_RamerNative_scanDnsResolvers
func Java_org_ramer_client_RamerNative_scanDnsResolvers(env *C.JNIEnv, cls C.jclass, profileJ C.jstring) (out C.jstring) {
	defer func() {
		if r := recover(); r != nil {
			out = returnCStringToJava(env, `{"ok":false,"resolvers":[],"error":"native panic recovered"}`)
		}
	}()
	cStr := C.ramerJstrToC(env, profileJ)
	profileJSON := ""
	if cStr != nil {
		profileJSON = C.GoString(cStr)
		C.ramerReleaseJstr(env, profileJ, cStr)
	}
	return returnCStringToJava(env, transport.ScanDnsResolversJSON(profileJSON))
}

//export Java_org_ramer_client_RamerNative_getDnsScanProgress
func Java_org_ramer_client_RamerNative_getDnsScanProgress(env *C.JNIEnv, cls C.jclass) (out C.jstring) {
	defer func() {
		if r := recover(); r != nil {
			out = returnCStringToJava(env, `{"active":false,"stage":"idle","total":0,"tested":0,"healthy":0,"verified":0}`)
		}
	}()
	return returnCStringToJava(env, transport.GetDnsScanProgressJSON())
}

//export Java_org_ramer_client_RamerNative_stopDnsScan
func Java_org_ramer_client_RamerNative_stopDnsScan(env *C.JNIEnv, cls C.jclass) {
	defer func() {
		_ = recover()
	}()
	transport.StopDnsScan()
}

//export Java_org_ramer_client_RamerNative_pingDnsConfig
func Java_org_ramer_client_RamerNative_pingDnsConfig(env *C.JNIEnv, cls C.jclass, profileJ C.jstring) (out C.jstring) {
	defer func() {
		if r := recover(); r != nil {
			out = returnCStringToJava(env, `{"ok":false,"delay_ms":-1,"error":"native panic recovered"}`)
		}
	}()
	cStr := C.ramerJstrToC(env, profileJ)
	profileJSON := ""
	if cStr != nil {
		profileJSON = C.GoString(cStr)
		C.ramerReleaseJstr(env, profileJ, cStr)
	}
	return returnCStringToJava(env, transport.PingDnsConfigJSON(profileJSON))
}

//export Java_org_ramer_client_RamerNative_measureLivePing
func Java_org_ramer_client_RamerNative_measureLivePing(env *C.JNIEnv, cls C.jclass) (out C.jstring) {
	defer func() {
		if r := recover(); r != nil {
			out = returnCStringToJava(env, `{"ok":false,"delay_ms":-1,"error":"panic recovered"}`)
		}
	}()
	return returnCStringToJava(env, transport.MeasureLivePingJSON())
}

//export Java_org_ramer_client_RamerNative_fetchExitIpInfoJson
func Java_org_ramer_client_RamerNative_fetchExitIpInfoJson(env *C.JNIEnv, cls C.jclass) (out C.jstring) {
	defer func() {
		if r := recover(); r != nil {
			out = returnCStringToJava(env, `{"ok":false,"error":"panic recovered"}`)
		}
	}()
	return returnCStringToJava(env, transport.FetchExitIPInfoJSON())
}

//export Java_org_ramer_client_RamerNative_firefoxLoginWithEmail
func Java_org_ramer_client_RamerNative_firefoxLoginWithEmail(env *C.JNIEnv, cls C.jclass, reqJ C.jstring) (out C.jstring) {
	defer func() {
		if r := recover(); r != nil {
			out = returnCStringToJava(env, `{"ok":false,"error":"panic recovered"}`)
		}
	}()
	cStr := C.ramerJstrToC(env, reqJ)
	reqJSON := ""
	if cStr != nil {
		reqJSON = C.GoString(cStr)
		C.ramerReleaseJstr(env, reqJ, cStr)
	}
	return returnCStringToJava(env, transport.FirefoxLoginWithEmailJSON(reqJSON))
}

//export Java_org_ramer_client_RamerNative_firefoxExchangeOAuthCode
func Java_org_ramer_client_RamerNative_firefoxExchangeOAuthCode(env *C.JNIEnv, cls C.jclass, reqJ C.jstring) (out C.jstring) {
	defer func() {
		if r := recover(); r != nil {
			out = returnCStringToJava(env, `{"ok":false,"error":"panic recovered"}`)
		}
	}()
	cStr := C.ramerJstrToC(env, reqJ)
	reqJSON := ""
	if cStr != nil {
		reqJSON = C.GoString(cStr)
		C.ramerReleaseJstr(env, reqJ, cStr)
	}
	return returnCStringToJava(env, transport.FirefoxExchangeOAuthCodeJSON(reqJSON))
}

//export Java_org_ramer_client_RamerNative_firefoxDeriveAuthPW
func Java_org_ramer_client_RamerNative_firefoxDeriveAuthPW(env *C.JNIEnv, cls C.jclass, reqJ C.jstring) (out C.jstring) {
	defer func() {
		if r := recover(); r != nil {
			out = returnCStringToJava(env, `{"ok":false,"error":"panic recovered"}`)
		}
	}()
	cStr := C.ramerJstrToC(env, reqJ)
	reqJSON := ""
	if cStr != nil {
		reqJSON = C.GoString(cStr)
		C.ramerReleaseJstr(env, reqJ, cStr)
	}
	return returnCStringToJava(env, transport.FirefoxDeriveAuthPWJSON(reqJSON))
}

//export Java_org_ramer_client_RamerNative_version
func Java_org_ramer_client_RamerNative_version(env *C.JNIEnv, cls C.jclass) (out C.jstring) {
	defer func() {
		if r := recover(); r != nil {
			out = returnCStringToJava(env, "3.3.0")
		}
	}()
	return returnCStringToJava(env, "3.3.0")
}

func main() {}
