package transport

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	xraycore "github.com/xtls/xray-core/core"
	"golang.org/x/net/http2"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

const defaultWarpPeerPubKey = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="

const (
	mciWarpMTU               = 1280
	aetherInnerGoolWgMTU     = 1140
	aetherInnerGoolMasqueMTU = 1100
	mciProbeTargetBytes      = 32768
	mciProbeWarmupBytes      = 12288
	mciMinSustainedBps       = 8 * 1024
	mciProactiveUdpRotateAge = 28 * time.Second
	mciProactiveUdpMinBytes  = 32 * 1024
)

var defaultWarpFallbackEndpoints = []string{
	"162.159.198.111:894",
	"162.159.199.161:894",
	"188.114.97.3:894",
	"162.159.192.1:2408",
	"162.159.198.249:500",
	"162.159.199.46:4500",
	"162.159.193.1:500",
	"162.159.195.1:4500",
	"188.114.96.12:1701",
	"162.159.192.8:859",
	"188.114.98.224:908",
	"162.159.195.15:2408",
	"188.114.96.191:880",
	"188.114.99.5:1018",
	"162.159.193.5:878",
	"188.114.97.14:4177",
	"162.159.196.1:2408",
	"162.159.197.1:500",
	"162.159.194.1:4500",
	"188.114.96.1:2408",
	"188.114.97.1:500",
	"188.114.98.1:4500",
	"188.114.99.1:894",
	"8.6.112.1:2408",
	"8.6.112.5:500",
	"162.159.198.183:2408",
	"162.159.199.186:2408",
	"162.159.198.206:500",
	"162.159.192.1:500",
	"162.159.192.1:4500",
	"162.159.192.1:1701",
	"162.159.193.1:2408",
	"162.159.193.1:4500",
	"162.159.195.1:2408",
	"162.159.195.1:500",
	"162.159.198.1:2408",
	"162.159.198.2:2408",
	"162.159.199.1:2408",
	"162.159.199.2:500",
	"188.114.96.0:2408",
	"188.114.96.2:2408",
	"188.114.97.0:500",
	"188.114.97.2:2408",
	"188.114.98.0:4500",
	"188.114.98.2:2408",
	"188.114.99.0:2408",
	"188.114.99.2:2408",
	"8.34.70.1:2408",
	"8.35.211.1:2408",
	"8.39.125.1:2408",
	"8.39.204.1:2408",
	"8.47.69.1:2408",
	"162.159.192.6:2408",
	"162.159.192.10:2408",
	"162.159.192.15:2408",
	"162.159.192.21:500",
	"162.159.193.4:2408",
	"162.159.193.9:500",
	"162.159.193.17:4500",
	"162.159.195.2:2408",
	"162.159.195.6:500",
	"162.159.195.12:4500",
}

var mciWarpExtraEndpoints = []string{
	"162.159.198.198:854",
	"162.159.199.13:500",
	"162.159.198.193:500",
	"162.159.199.161:4500",
	"162.159.198.193:4500",
	"162.159.199.46:500",
	"162.159.198.198:1701",
	"162.159.199.192:880",
	"162.159.199.13:4500",
	"162.159.199.13:864",
	"162.159.192.2:942",
	"188.114.96.3:3854",
	"162.159.193.10:7559",
	"188.114.98.12:8642",
	"162.159.195.8:2371",
	"188.114.97.7:5279",
	"162.159.192.9:8854",
	"188.114.99.8:4198",
	"162.159.193.6:939",
	"188.114.96.7:854",
	"188.114.98.5:928",
	"162.159.195.5:7156",
	"162.159.192.14:1074",
	"188.114.97.19:3476",
	"162.159.193.15:7103",
	"188.114.99.3:4500",
	"162.159.192.4:955",
	"162.159.192.7:968",
	"162.159.193.2:987",
	"162.159.193.14:1002",
	"162.159.195.4:1180",
	"162.159.195.9:1387",
	"162.159.196.5:1843",
	"162.159.197.4:2506",
	"162.159.198.12:3138",
	"162.159.199.22:3581",
	"188.114.96.23:4233",
	"188.114.97.27:5956",
	"188.114.98.33:7152",
	"188.114.99.19:7281",
	"162.159.192.18:8319",
	"162.159.193.21:8742",
	"162.159.195.22:8886",
	"188.114.96.88:2408",
	"188.114.97.88:894",
	"188.114.98.88:500",
	"188.114.99.88:4500",
	"162.159.198.72:2408",
	"162.159.198.125:894",
	"162.159.199.87:500",
	"162.159.199.117:4500",
	"162.159.192.30:2408",
	"162.159.192.54:500",
	"162.159.192.88:4500",
	"162.159.192.120:894",
	"162.159.192.164:859",
	"162.159.192.192:908",
	"162.159.192.220:1701",
	"162.159.193.24:2408",
	"162.159.193.48:500",
	"162.159.193.72:4500",
	"162.159.193.96:894",
	"162.159.193.128:864",
	"162.159.193.160:928",
	"162.159.193.192:942",
	"162.159.193.224:1018",
	"162.159.195.18:2408",
	"162.159.195.42:500",
	"162.159.195.78:4500",
	"162.159.195.112:894",
	"162.159.195.144:854",
	"162.159.195.176:880",
	"162.159.195.208:1701",
	"162.159.195.236:2371",
	"162.159.196.16:2408",
	"162.159.196.32:500",
	"162.159.196.64:4500",
	"162.159.196.128:894",
	"162.159.196.192:878",
	"162.159.197.16:2408",
	"162.159.197.48:500",
	"162.159.197.96:4500",
	"162.159.197.144:894",
	"162.159.197.200:939",
	"162.159.198.24:2408",
	"162.159.198.60:500",
	"162.159.198.132:4500",
	"162.159.198.168:894",
	"162.159.198.216:928",
	"162.159.199.32:2408",
	"162.159.199.64:500",
	"162.159.199.96:4500",
	"162.159.199.144:894",
	"162.159.199.180:880",
	"162.159.199.228:1701",
	"188.114.96.15:2408",
	"188.114.96.33:500",
	"188.114.96.64:4500",
	"188.114.96.96:894",
	"188.114.96.128:859",
	"188.114.96.176:908",
	"188.114.96.212:1074",
	"188.114.97.18:2408",
	"188.114.97.36:500",
	"188.114.97.72:4500",
	"188.114.97.104:894",
	"188.114.97.144:864",
	"188.114.97.188:942",
	"188.114.97.224:1701",
	"188.114.98.16:2408",
	"188.114.98.48:500",
	"188.114.98.76:4500",
	"188.114.98.112:894",
	"188.114.98.152:878",
	"188.114.98.192:928",
	"188.114.98.232:1018",
	"188.114.99.14:2408",
	"188.114.99.38:500",
	"188.114.99.72:4500",
	"188.114.99.108:894",
	"188.114.99.160:880",
	"188.114.99.200:955",
	"188.114.99.240:1701",
	"8.6.112.10:2408",
	"8.6.112.20:500",
	"8.6.112.40:4500",
	"8.6.112.80:894",
	"8.34.70.10:2408",
	"8.34.70.50:500",
	"8.35.211.12:2408",
	"8.35.211.44:4500",
	"8.39.125.15:2408",
	"8.39.125.60:894",
	"8.39.204.22:2408",
	"8.39.204.77:500",
	"8.47.69.18:2408",
	"8.47.69.64:4500",
}

var warpDeepScanExtraEndpoints = []string{
	"162.159.192.3:864",
	"162.159.192.5:890",
	"162.159.192.12:908",
	"162.159.192.20:1701",
	"162.159.192.45:2408",
	"162.159.192.77:500",
	"162.159.192.104:4500",
	"162.159.192.136:894",
	"162.159.192.152:939",
	"162.159.192.178:1074",
	"162.159.192.205:2408",
	"162.159.192.238:500",
	"162.159.193.3:878",
	"162.159.193.8:928",
	"162.159.193.12:1701",
	"162.159.193.34:4500",
	"162.159.193.66:894",
	"162.159.193.84:2408",
	"162.159.193.112:500",
	"162.159.193.140:854",
	"162.159.193.175:880",
	"162.159.193.208:1387",
	"162.159.193.241:2408",
	"162.159.194.2:2408",
	"162.159.194.5:854",
	"162.159.194.18:500",
	"162.159.194.44:4500",
	"162.159.194.96:894",
	"162.159.194.148:1701",
	"162.159.194.202:2408",
	"162.159.195.3:500",
	"162.159.195.11:939",
	"162.159.195.29:1018",
	"162.159.195.64:2408",
	"162.159.195.92:4500",
	"162.159.195.128:894",
	"162.159.195.162:928",
	"162.159.195.190:1074",
	"162.159.195.222:2408",
	"162.159.195.248:500",
	"162.159.196.1:2408",
	"162.159.196.8:894",
	"162.159.196.19:4500",
	"162.159.196.48:500",
	"162.159.196.82:2408",
	"162.159.196.115:859",
	"162.159.196.160:1701",
	"162.159.196.218:4500",
	"162.159.197.1:2408",
	"162.159.197.9:500",
	"162.159.197.25:880",
	"162.159.197.62:4500",
	"162.159.197.108:894",
	"162.159.197.168:1701",
	"162.159.197.224:2408",
	"162.159.198.18:859",
	"162.159.198.44:942",
	"162.159.198.96:2408",
	"162.159.198.144:4500",
	"162.159.198.180:500",
	"162.159.198.212:894",
	"162.159.198.240:1701",
	"162.159.199.18:878",
	"162.159.199.55:928",
	"162.159.199.128:2408",
	"162.159.199.210:894",
	"162.159.199.242:500",
	"188.114.96.2:859",
	"188.114.96.19:880",
	"188.114.96.45:8854",
	"188.114.96.112:2408",
	"188.114.96.164:500",
	"188.114.96.202:4500",
	"188.114.96.238:894",
	"188.114.97.5:942",
	"188.114.97.11:1018",
	"188.114.97.48:2408",
	"188.114.97.120:4500",
	"188.114.97.162:500",
	"188.114.97.204:894",
	"188.114.97.244:1701",
	"188.114.98.3:2371",
	"188.114.98.18:3854",
	"188.114.98.54:894",
	"188.114.98.133:2408",
	"188.114.98.170:500",
	"188.114.98.206:4500",
	"188.114.98.248:908",
	"188.114.99.2:4177",
	"188.114.99.12:7559",
	"188.114.99.64:500",
	"188.114.99.148:1701",
	"188.114.99.184:2408",
	"188.114.99.222:4500",
	"188.114.99.250:894",
	"8.6.112.1:2408",
	"8.6.112.2:500",
	"8.6.112.3:4500",
	"8.6.112.4:894",
	"8.6.112.6:1701",
	"8.6.112.16:2408",
	"8.6.112.32:500",
	"8.6.112.64:4500",
	"8.6.112.128:894",
	"8.34.70.4:2408",
	"8.34.70.24:500",
	"8.34.70.88:4500",
	"8.35.211.6:2408",
	"8.35.211.30:894",
	"8.35.211.96:500",
	"8.39.125.8:2408",
	"8.39.125.44:4500",
	"8.39.125.120:894",
	"8.39.204.5:2408",
	"8.39.204.48:500",
	"8.39.204.140:4500",
	"8.47.69.3:2408",
	"8.47.69.32:894",
	"8.47.69.112:500",
}

// Official Cloudflare WARP / Engage IPv4 CIDRs sampled dynamically in deep/balanced scans.
var aetherWarpV4Cidrs = []string{
	"162.159.192.0/24",
	"162.159.193.0/24",
	"162.159.194.0/24",
	"162.159.195.0/24",
	"162.159.196.0/24",
	"162.159.197.0/24",
	"162.159.198.0/24",
	"162.159.199.0/24",
	"188.114.96.0/24",
	"188.114.97.0/24",
	"188.114.98.0/24",
	"188.114.99.0/24",
	"8.6.112.0/24",
	"8.34.70.0/24",
	"8.35.211.0/24",
	"8.39.125.0/24",
	"8.39.204.0/24",
	"8.47.69.0/24",
}

// Official Cloudflare Anycast IPv4 CIDRs (https://www.cloudflare.com/ips-v4/) for massive MASQUE pool sampling.
var aetherMasqueV4Cidrs = []string{
	"162.159.192.0/21",
	"162.159.128.0/17",
	"188.114.96.0/20",
	"104.16.0.0/13",
	"104.24.0.0/14",
	"172.64.0.0/13",
	"141.101.64.0/18",
	"108.162.192.0/18",
	"198.41.128.0/17",
	"190.93.240.0/20",
	"197.234.240.0/22",
	"131.0.72.0/22",
	"173.245.48.0/20",
	"103.21.244.0/22",
	"103.22.200.0/22",
	"103.31.4.0/22",
	"162.158.0.0/15",
}

var aetherWarpScanPorts = []string{"2408", "500", "4500", "894", "854", "859", "864", "878", "880", "908", "928", "942", "1018", "1701"}

var mciWarpIPv6Endpoints = []string{
	"[2606:4700:d0::a29f:c001]:2408",
	"[2606:4700:d0::a29f:c101]:500",
	"[2606:4700:d1::a29f:c001]:4500",
	"[2606:4700:d0::a29f:c6b7]:894",
	"[2606:4700:d0::a29f:c7b7]:2408",
	"[2606:4700:d0::a29f:c772]:854",
	"[2606:4700:d0::a29f:c002]:2408",
	"[2606:4700:d0::a29f:c003]:859",
	"[2606:4700:d0::a29f:c005]:864",
	"[2606:4700:d0::a29f:c102]:878",
	"[2606:4700:d0::a29f:c105]:880",
	"[2606:4700:d0::a29f:c301]:2408",
	"[2606:4700:d0::a29f:c302]:500",
	"[2606:4700:d1::a29f:c101]:4500",
	"[2606:4700:d1::a29f:c002]:894",
	"[2606:4700:d1::a29f:c601]:1701",
	"[2606:4700:d0::a29f:c601]:2408",
	"[2606:4700:d0::a29f:c602]:4500",
	"[2606:4700:d0::a29f:c702]:500",
	"[2606:4700:d0::a29f:c6ce]:908",
	"[2606:4700:d0::a29f:c004]:2408",
	"[2606:4700:d0::a29f:c006]:500",
	"[2606:4700:d0::a29f:c008]:4500",
	"[2606:4700:d0::a29f:c009]:894",
	"[2606:4700:d0::a29f:c010]:2408",
	"[2606:4700:d0::a29f:c103]:2408",
	"[2606:4700:d0::a29f:c106]:500",
	"[2606:4700:d0::a29f:c10a]:4500",
	"[2606:4700:d0::a29f:c201]:2408",
	"[2606:4700:d0::a29f:c202]:500",
	"[2606:4700:d0::a29f:c305]:4500",
	"[2606:4700:d0::a29f:c401]:2408",
	"[2606:4700:d0::a29f:c501]:500",
	"[2606:4700:d0::a29f:c60a]:894",
	"[2606:4700:d0::a29f:c705]:2408",
	"[2606:4700:d0::a29f:c710]:4500",
	"[2606:4700:d1::a29f:c003]:2408",
	"[2606:4700:d1::a29f:c005]:500",
	"[2606:4700:d1::a29f:c008]:4500",
	"[2606:4700:d1::a29f:c102]:894",
	"[2606:4700:d1::a29f:c105]:2408",
	"[2606:4700:d1::a29f:c301]:500",
	"[2606:4700:d1::a29f:c501]:4500",
	"[2606:4700:d1::a29f:c602]:894",
	"[2606:4700:d1::a29f:c701]:2408",
	"[2606:4700:d1::a29f:c702]:500",
	"[2606:4700:d1::a29f:c705]:4500",
	"[2606:4700:d0::a29f:c60f]:880",
}

const (
	defaultMasqueSni          = "www.cloudflare.com"
	fallbackMasqueSni         = "consumer-masque.cloudflareclient.com"
	defaultCoreMasqueSniCount = 23
	masqueSendBatchSz         = 32 * 1024
)

// Whitelisted SNIs verified to bypass IPv4 MASQUE-H2 SNI filtering when www.cloudflare.com is blocked.
var defaultMasqueWhitelistSnis = []string{
	"chatgpt.com",
	"speedtest.net",
	"npmjs.com",
	"researchgate.net",
	"hcaptcha.com",
	"github.com",
	"chess.com",
	"cloudflareinsights.com",
	"grok.com",
	"elsevier.com",
	"qaraati.ir",
	"iranva.ir",
	"app.hubspot.com",
	"masterwow.ir",
	"ilovepdf.com",
	"tgju.org",
	"sciencedirect.com",
	"hyundai.com",
	"verizon.com",
	"scopus.com",
	"tandfonline.com",
	"yahoo.com",
	"samsung.com",
	"speed.cloudflare.com",
	"one.one.one.one",
	"cloudflare-ipfs.com",
	"workers.dev",
	"pages.dev",
	"r2.dev",
	"trycloudflare.com",
	"challenges.cloudflare.com",
	"cdnjs.cloudflare.com",
	"radar.cloudflare.com",
	"developers.cloudflare.com",
	"blog.cloudflare.com",
	"dash.cloudflare.com",
	"pages.cloudflare.com",
	"cloudflarestatus.com",
	"imagedelivery.net",
	"cf-ipfs.com",
	"cloudflare.net",
	"jsdelivr.net",
	"cdn.jsdelivr.net",
	"unpkg.com",
	"cdnjs.com",
	"esm.sh",
	"skypack.dev",
	"fastly.net",
	"akamai.com",
	"akamaized.net",
	"edgekey.net",
	"edgesuite.net",
	"gcore.com",
	"bunny.net",
	"bunnycdn.com",
	"keycdn.com",
	"stackpath.com",
	"fast.com",
	"nperf.com",
	"ookla.com",
	"speedsmart.net",
	"testmy.net",
	"openspeedtest.com",
	"librespeed.org",
	"measurementlab.net",
	"turnstile.com",
	"arkoselabs.com",
	"geetest.com",
	"friendlycaptcha.com",
	"mcaptcha.org",
	"datadome.co",
	"perimeterx.com",
	"imperva.com",
	"incapsula.com",
	"sucuri.net",
	"quad9.net",
	"nextdns.io",
	"controld.com",
	"adguard-dns.io",
	"cleanbrowsing.org",
	"openai.com",
	"platform.openai.com",
	"cdn.openai.com",
	"claude.ai",
	"anthropic.com",
	"perplexity.ai",
	"poe.com",
	"you.com",
	"huggingface.co",
	"replicate.com",
	"groq.com",
	"together.ai",
	"mistral.ai",
	"cohere.com",
	"stability.ai",
	"runwayml.com",
	"elevenlabs.io",
	"deepseek.com",
	"qwen.ai",
	"x.ai",
	"cursor.com",
	"replit.com",
	"vercel.com",
	"netlify.com",
	"render.com",
	"fly.io",
	"railway.app",
	"supabase.com",
	"appwrite.io",
	"neon.tech",
	"planetscale.com",
	"turso.tech",
	"upstash.com",
	"convex.dev",
	"deno.land",
	"deno.com",
	"jsr.io",
	"bun.sh",
	"val.town",
	"glitch.com",
	"codepen.io",
	"jsfiddle.net",
	"codesandbox.io",
	"stackblitz.com",
	"observablehq.com",
	"kaggle.com",
	"colab.research.google.com",
	"hubspot.com",
	"hsforms.com",
	"intercom.com",
	"zendesk.com",
	"freshdesk.com",
	"crisp.chat",
	"tawk.to",
	"drift.com",
	"smallpdf.com",
	"pdf24.org",
	"sejda.com",
	"pdfcandy.com",
	"docupub.com",
	"sodapdf.com",
	"foxit.com",
	"nitro.com",
	"pdfgear.com",
	"tinypng.com",
	"squoosh.app",
	"remove.bg",
	"photopea.com",
	"canva.com",
	"figma.com",
	"miro.com",
	"notion.so",
	"notion.site",
	"airtable.com",
	"coda.io",
	"clickup.com",
	"trello.com",
	"asana.com",
	"monday.com",
	"linear.app",
	"atlassian.com",
	"bitbucket.org",
	"gitlab.com",
	"gitea.com",
	"codeberg.org",
	"sourceforge.net",
	"launchpad.net",
	"savannah.gnu.org",
	"sr.ht",
	"fossies.org",
	"git-scm.com",
	"github.io",
	"pages.github.com",
	"raw.githubusercontent.com",
	"api.github.com",
	"gist.github.com",
	"githubstatus.com",
	"statuspage.io",
	"uptime.com",
	"uptimerobot.com",
	"betterstack.com",
	"sentry.io",
	"datadoghq.com",
	"newrelic.com",
	"dynatrace.com",
	"splunk.com",
	"elastic.co",
	"grafana.com",
	"prometheus.io",
	"postman.com",
	"insomnia.rest",
	"swagger.io",
	"openapi.org",
	"graphql.org",
	"apollographql.com",
	"prisma.io",
	"drizzle.team",
	"typeorm.io",
	"sequelize.org",
	"sqlalchemy.org",
	"hibernate.org",
	"djangoproject.com",
	"palletsprojects.com",
	"fastapi.tiangolo.com",
	"flask.palletsprojects.com",
	"rubyonrails.org",
	"laravel.com",
	"symfony.com",
	"spring.io",
	"quarkus.io",
	"micronaut.io",
	"vertx.io",
	"ktor.io",
	"phoenixframework.org",
	"elixir-lang.org",
	"erlang.org",
	"nestjs.com",
	"expressjs.com",
	"fastify.dev",
	"hono.dev",
	"trpc.io",
	"zod.dev",
	"tanstack.com",
	"redux.js.org",
	"zustand-demo.pmnd.rs",
	"mobx.js.org",
	"pinia.vuejs.org",
	"pypi.org",
	"files.pythonhosted.org",
	"crates.io",
	"static.crates.io",
	"rubygems.org",
	"packagist.org",
	"nuget.org",
	"pkg.go.dev",
	"proxy.golang.org",
	"sum.golang.org",
	"nodejs.org",
	"python.org",
	"rust-lang.org",
	"golang.org",
	"go.dev",
	"typescriptlang.org",
	"kotlinlang.org",
	"swift.org",
	"dart.dev",
	"flutter.dev",
	"react.dev",
	"vuejs.org",
	"angular.dev",
	"svelte.dev",
	"nextjs.org",
	"nuxt.com",
	"astro.build",
	"vitejs.dev",
	"webpack.js.org",
	"rollupjs.org",
	"esbuild.github.io",
	"parceljs.org",
	"turborepo.com",
	"nx.dev",
	"pnpm.io",
	"yarnpkg.com",
	"npmjs.org",
	"bower.io",
	"gradle.org",
	"maven.apache.org",
	"mvnrepository.com",
	"jitpack.io",
	"clojars.org",
	"hex.pm",
	"hackage.haskell.org",
	"haskell.org",
	"scala-lang.org",
	"ocaml.org",
	"opam.ocaml.org",
	"cpan.org",
	"metacpan.org",
	"ctan.org",
	"lua.org",
	"luarocks.org",
	"ziglang.org",
	"nim-lang.org",
	"crystal-lang.org",
	"dlang.org",
	"fortran-lang.org",
	"julialang.org",
	"r-project.org",
	"posit.co",
	"anaconda.com",
	"conda.io",
	"conda-forge.org",
	"jupyter.org",
	"tensorflow.org",
	"pytorch.org",
	"scikit-learn.org",
	"keras.io",
	"numpy.org",
	"pandas.pydata.org",
	"scipy.org",
	"matplotlib.org",
	"plotly.com",
	"bokeh.org",
	"streamlit.io",
	"gradio.app",
	"langchain.com",
	"llamaindex.ai",
	"pinecone.io",
	"weaviate.io",
	"qdrant.tech",
	"milvus.io",
	"trychroma.com",
	"tailwindcss.com",
	"getbootstrap.com",
	"jquery.com",
	"fontawesome.com",
	"lucide.dev",
	"iconify.design",
	"heroicons.com",
	"radix-ui.com",
	"ui.shadcn.com",
	"mui.com",
	"ant.design",
	"chakra-ui.com",
	"mantine.dev",
	"daisyui.com",
	"headlessui.com",
	"docker.com",
	"hub.docker.com",
	"ghcr.io",
	"quay.io",
	"kubernetes.io",
	"helm.sh",
	"terraform.io",
	"opentofu.org",
	"ansible.com",
	"vagrantup.com",
	"packer.io",
	"consul.io",
	"vaultproject.io",
	"nomadproject.io",
	"hashicorp.com",
	"pulumi.com",
	"crossplane.io",
	"argo-cd.readthedocs.io",
	"fluxcd.io",
	"istio.io",
	"linkerd.io",
	"cilium.io",
	"calicoproject.org",
	"rancher.com",
	"portainer.io",
	"openshift.com",
	"nixos.org",
	"nixos.wiki",
	"guix.gnu.org",
	"brew.sh",
	"chocolatey.org",
	"scoop.sh",
	"snapcraft.io",
	"flathub.org",
	"appimage.org",
	"ubuntu.com",
	"debian.org",
	"fedoraproject.org",
	"archlinux.org",
	"opensuse.org",
	"alpinelinux.org",
	"gentoo.org",
	"manjaro.org",
	"rockylinux.org",
	"almalinux.org",
	"kernel.org",
	"gnu.org",
	"fsf.org",
	"apache.org",
	"nginx.org",
	"haproxy.org",
	"caddyserver.com",
	"traefik.io",
	"envoyproxy.io",
	"openssl.org",
	"letsencrypt.org",
	"certbot.eff.org",
	"icann.org",
	"iana.org",
	"ietf.org",
	"w3.org",
	"unicode.org",
	"iso.org",
	"ieee.org",
	"acm.org",
	"stackoverflow.com",
	"stackexchange.com",
	"superuser.com",
	"serverfault.com",
	"askubuntu.com",
	"mathoverflow.net",
	"developer.mozilla.org",
	"developer.apple.com",
	"developer.android.com",
	"learn.microsoft.com",
	"dotnet.microsoft.com",
	"code.visualstudio.com",
	"jetbrains.com",
	"sublimetext.com",
	"neovim.io",
	"vim.org",
	"emacs.org",
	"eclipse.org",
	"redis.io",
	"valkey.io",
	"memcached.org",
	"mongodb.com",
	"postgresql.org",
	"mysql.com",
	"mariadb.org",
	"sqlite.org",
	"cockroachlabs.com",
	"yugabyte.com",
	"pingcap.com",
	"clickhouse.com",
	"duckdb.org",
	"scylladb.com",
	"neo4j.com",
	"influxdata.com",
	"timescale.com",
	"questdb.io",
	"victoriametrics.com",
	"minio.io",
	"ceph.io",
	"longhorn.io",
	"sonarqube.org",
	"sonarsource.com",
	"snyk.io",
	"codecov.io",
	"coveralls.io",
	"codacy.com",
	"codeclimate.com",
	"circleci.com",
	"buildkite.com",
	"cypress.io",
	"playwright.dev",
	"selenium.dev",
	"puppeteer.dev",
	"k6.io",
	"locust.io",
	"jmeter.apache.org",
	"gatling.io",
	"web.dev",
	"caniuse.com",
	"css-tricks.com",
	"smashingmagazine.com",
	"alistapart.com",
	"refactoring.guru",
	"martinfowler.com",
	"leetcode.com",
	"hackerrank.com",
	"codeforces.com",
	"atcoder.jp",
	"exercism.org",
	"freecodecamp.org",
	"w3schools.com",
	"geeksforgeeks.org",
	"tutorialspoint.com",
	"javatpoint.com",
	"baeldung.com",
	"realpython.com",
	"digitalocean.com",
	"linode.com",
	"vultr.com",
	"hetzner.com",
	"ovhcloud.com",
	"scaleway.com",
	"upcloud.com",
	"ionos.com",
	"contabo.com",
	"namecheap.com",
	"porkbun.com",
	"godaddy.com",
	"gandi.net",
	"hover.com",
	"dynadot.com",
	"whois.com",
	"dnschecker.org",
	"whatsmydns.net",
	"mxtoolbox.com",
	"ssllabs.com",
	"crt.sh",
	"bgp.he.net",
	"shodan.io",
	"censys.io",
	"ipinfo.io",
	"ipapi.co",
	"ipify.org",
	"ifconfig.me",
	"icanhazip.com",
	"browserleaks.com",
	"ipleak.net",
	"dnsleaktest.com",
	"springer.com",
	"link.springer.com",
	"nature.com",
	"science.org",
	"sciencemag.org",
	"pnas.org",
	"cell.com",
	"thelancet.com",
	"nejm.org",
	"jamanetwork.com",
	"bmj.com",
	"wiley.com",
	"onlinelibrary.wiley.com",
	"sagepub.com",
	"journals.sagepub.com",
	"oup.com",
	"academic.oup.com",
	"cambridge.org",
	"mitpress.mit.edu",
	"jstor.org",
	"proquest.com",
	"ebsco.com",
	"gale.com",
	"mdpi.com",
	"frontiersin.org",
	"plos.org",
	"journals.plos.org",
	"biomedcentral.com",
	"degruyter.com",
	"brill.com",
	"worldscientific.com",
	"iopscience.iop.org",
	"iop.org",
	"aps.org",
	"aip.org",
	"acs.org",
	"pubs.acs.org",
	"rsc.org",
	"pubs.rsc.org",
	"asme.org",
	"asce.org",
	"siam.org",
	"ams.org",
	"aaas.org",
	"royalsocietypublishing.org",
	"royalsociety.org",
	"arxiv.org",
	"biorxiv.org",
	"medrxiv.org",
	"ssrn.com",
	"zenodo.org",
	"figshare.com",
	"osf.io",
	"orcid.org",
	"crossref.org",
	"doi.org",
	"pubmed.ncbi.nlm.nih.gov",
	"ncbi.nlm.nih.gov",
	"nih.gov",
	"cdc.gov",
	"who.int",
	"unesco.org",
	"semanticscholar.org",
	"connectedpapers.com",
	"scholar.google.com",
	"webofscience.com",
	"clarivate.com",
	"openreview.net",
	"neurips.cc",
	"icml.cc",
	"iclr.cc",
	"cvpr.thecvf.com",
	"aclanthology.org",
	"dblp.org",
	"citeseerx.ist.psu.edu",
	"core.ac.uk",
	"doaj.org",
	"base-search.net",
	"scielo.org",
	"harvard.edu",
	"stanford.edu",
	"mit.edu",
	"berkeley.edu",
	"caltech.edu",
	"princeton.edu",
	"yale.edu",
	"columbia.edu",
	"cornell.edu",
	"upenn.edu",
	"uchicago.edu",
	"nyu.edu",
	"ucla.edu",
	"umich.edu",
	"utexas.edu",
	"washington.edu",
	"wisc.edu",
	"illinois.edu",
	"gatech.edu",
	"cmu.edu",
	"purdue.edu",
	"osu.edu",
	"psu.edu",
	"umd.edu",
	"unc.edu",
	"duke.edu",
	"jhu.edu",
	"northwestern.edu",
	"brown.edu",
	"dartmouth.edu",
	"rice.edu",
	"vanderbilt.edu",
	"emory.edu",
	"usc.edu",
	"ucsd.edu",
	"ucdavis.edu",
	"ucsb.edu",
	"uci.edu",
	"ucsc.edu",
	"umn.edu",
	"ufl.edu",
	"bu.edu",
	"tufts.edu",
	"northeastern.edu",
	"nyit.edu",
	"rit.edu",
	"rpi.edu",
	"wpi.edu",
	"vt.edu",
	"ncsu.edu",
	"tamu.edu",
	"ox.ac.uk",
	"cam.ac.uk",
	"imperial.ac.uk",
	"ucl.ac.uk",
	"ed.ac.uk",
	"kcl.ac.uk",
	"manchester.ac.uk",
	"lse.ac.uk",
	"warwick.ac.uk",
	"bristol.ac.uk",
	"glasgow.ac.uk",
	"birmingham.ac.uk",
	"leeds.ac.uk",
	"sheffield.ac.uk",
	"nottingham.ac.uk",
	"southampton.ac.uk",
	"ethz.ch",
	"epfl.ch",
	"unizh.ch",
	"unige.ch",
	"unibas.ch",
	"tum.de",
	"lmu.de",
	"rwth-aachen.de",
	"kit.edu",
	"uni-heidelberg.de",
	"hu-berlin.de",
	"fu-berlin.de",
	"tu-berlin.de",
	"tu-dresden.de",
	"uni-bonn.de",
	"uni-freiburg.de",
	"mpg.de",
	"cern.ch",
	"desy.de",
	"sorbonne-universite.fr",
	"polytechnique.fr",
	"ens.psl.eu",
	"universite-paris-saclay.fr",
	"cnrs.fr",
	"inria.fr",
	"kuleuven.be",
	"ugent.be",
	"tudelft.nl",
	"uva.nl",
	"uu.nl",
	"leidenuniv.nl",
	"tue.nl",
	"wur.nl",
	"rug.nl",
	"ku.dk",
	"dtu.dk",
	"kth.se",
	"chalmers.se",
	"lu.se",
	"uu.se",
	"uio.no",
	"ntnu.no",
	"aalto.fi",
	"helsinki.fi",
	"polimi.it",
	"unibo.it",
	"uniroma1.it",
	"upm.es",
	"upc.edu",
	"ub.edu",
	"tecnico.ulisboa.pt",
	"tcd.ie",
	"ucd.ie",
	"u-tokyo.ac.jp",
	"kyoto-u.ac.jp",
	"titech.ac.jp",
	"osaka-u.ac.jp",
	"tohoku.ac.jp",
	"nagoya-u.ac.jp",
	"kyushu-u.ac.jp",
	"keio.ac.jp",
	"waseda.jp",
	"snu.ac.kr",
	"kaist.ac.kr",
	"postech.ac.kr",
	"yonsei.ac.kr",
	"korea.ac.kr",
	"nus.edu.sg",
	"ntu.edu.sg",
	"smu.edu.sg",
	"hku.hk",
	"ust.hk",
	"cuhk.edu.hk",
	"tsinghua.edu.cn",
	"pku.edu.cn",
	"fudan.edu.cn",
	"sjtu.edu.cn",
	"zju.edu.cn",
	"ustc.edu.cn",
	"nju.edu.cn",
	"utoronto.ca",
	"ubc.ca",
	"mcgill.ca",
	"uwaterloo.ca",
	"ualberta.ca",
	"umontreal.ca",
	"mcmaster.ca",
	"queensu.ca",
	"unimelb.edu.au",
	"sydney.edu.au",
	"anu.edu.au",
	"unsw.edu.au",
	"uq.edu.au",
	"monash.edu",
	"uwa.edu.au",
	"adelaide.edu.au",
	"auckland.ac.nz",
	"otago.ac.nz",
	"metu.edu.tr",
	"itu.edu.tr",
	"boun.edu.tr",
	"bilkent.edu.tr",
	"kfupm.edu.sa",
	"kaust.edu.sa",
	"ku.ac.ae",
	"nyuad.nyu.edu",
	"technion.ac.il",
	"weizmann.ac.il",
	"iitb.ac.in",
	"iitd.ac.in",
	"iisc.ac.in",
	"usp.br",
	"unicamp.br",
	"unam.mx",
	"tec.mx",
	"uct.ac.za",
	"wits.ac.za",
	"aparat.com",
	"digikala.com",
	"divar.ir",
	"sheypoor.com",
	"snapp.ir",
	"snappfood.ir",
	"tapsi.ir",
	"torob.com",
	"emalls.ir",
	"basalam.com",
	"fidibo.com",
	"taaghche.com",
	"cafebazaar.ir",
	"myket.ir",
	"sibapp.ir",
	"sibche.com",
	"anardoni.com",
	"filimo.com",
	"namava.ir",
	"telewebion.com",
	"lenz.ir",
	"rubika.ir",
	"eitaa.com",
	"bale.ai",
	"soroushplus.ir",
	"gap.im",
	"igap.net",
	"virgool.io",
	"jobinja.ir",
	"jobvision.ir",
	"karboom.io",
	"ponisha.ir",
	"karlancer.com",
	"shaparak.ir",
	"bmi.ir",
	"bankmellat.ir",
	"tejaratbank.ir",
	"bsi.ir",
	"banksepah.ir",
	"bki.ir",
	"bank-maskan.ir",
	"sb24.ir",
	"parsian-bank.ir",
	"bpi.ir",
	"bankpasargad.com",
	"enbank.ir",
	"sinabank.ir",
	"postbank.ir",
	"tourismbank.ir",
	"izbank.ir",
	"rb24.ir",
	"day24.ir",
	"karafarinbank.ir",
	"hibank24.ir",
	"blubank.com",
	"wepod.ir",
	"blu.bank",
	"zarinpal.com",
	"idpay.ir",
	"zibal.ir",
	"payping.ir",
	"nextpay.org",
	"vandar.io",
	"jibit.ir",
	"sizpay.ir",
	"nobitex.ir",
	"wallex.ir",
	"ramzinex.com",
	"bitpin.ir",
	"abantether.com",
	"tetherland.com",
	"ompfinex.com",
	"faradars.org",
	"maktabkhooneh.org",
	"quera.org",
	"daneshjooyar.com",
	"roocket.ir",
	"sabzlearn.ir",
	"toplearn.com",
	"7learn.com",
	"ut.ac.ir",
	"sharif.edu",
	"sharif.ir",
	"aut.ac.ir",
	"iust.ac.ir",
	"sbu.ac.ir",
	"atu.ac.ir",
	"kntu.ac.ir",
	"modares.ac.ir",
	"tums.ac.ir",
	"sbmu.ac.ir",
	"iums.ac.ir",
	"um.ac.ir",
	"ui.ac.ir",
	"iut.ac.ir",
	"shirazu.ac.ir",
	"tabrizu.ac.ir",
	"iau.ac.ir",
	"pnu.ac.ir",
	"tvu.ac.ir",
	"uok.ac.ir",
	"guilan.ac.ir",
	"umz.ac.ir",
	"scu.ac.ir",
	"uk.ac.ir",
	"semnan.ac.ir",
	"qut.ac.ir",
	"yazd.ac.ir",
	"razi.ac.ir",
	"basu.ac.ir",
	"birjand.ac.ir",
	"du.ac.ir",
	"nit.ac.ir",
	"sut.ac.ir",
	"shahroodut.ac.ir",
	"znu.ac.ir",
	"kashanu.ac.ir",
	"buqa.ac.ir",
	"hsu.ac.ir",
	"usb.ac.ir",
	"irna.ir",
	"isna.ir",
	"tasnimnews.com",
	"farsnews.ir",
	"mehrnews.com",
	"yjc.ir",
	"khabaronline.ir",
	"tabnak.ir",
	"asriran.com",
	"entekhab.ir",
	"fararu.com",
	"varzesh3.com",
	"zoomit.ir",
	"digiato.com",
	"sakhtafzarmag.com",
	"gadgetnews.net",
	"soft98.ir",
	"yasdl.com",
	"downloadha.com",
	"p30download.ir",
	"sarzamindownload.com",
	"patoghu.com",
	"blogfa.com",
	"persianblog.ir",
	"ninisite.com",
	"beytoote.com",
	"namnak.com",
	"setare.com",
	"kojaro.com",
	"alibaba.ir",
	"flightio.com",
	"snapptrip.com",
	"jabama.com",
	"jajiga.com",
	"otaghak.com",
	"mrbilit.com",
	"safarmarket.com",
	"raja.ir",
	"iranair.com",
	"mahan.aero",
	"kishair.aero",
	"mci.ir",
	"irancell.ir",
	"rightel.ir",
	"shatel.ir",
	"asiatech.ir",
	"parsonline.com",
	"hiweb.ir",
	"mokhaberat.ir",
	"zi-tel.com",
	"mbn.ir",
	"pishgaman.net",
	"afranet.ir",
	"arvancloud.ir",
	"arvancloud.com",
	"parspack.com",
	"hostiran.net",
	"iranhost.com",
	"bertina.ir",
	"limoo.host",
	"mizbanfa.net",
	"time.ir",
	"bahesab.ir",
	"kitset.ir",
	"sid.ir",
	"magiran.com",
	"noormags.ir",
	"ensani.ir",
	"civilica.com",
	"elmnet.ir",
	"irandoc.ac.ir",
	"sanad.iau.ir",
	"sanjesh.org",
	"azmoon.org",
	"medu.ir",
	"shad.ir",
	"my.gov.ir",
	"adliran.ir",
	"tax.gov.ir",
	"epolice.ir",
	"ssaa.ir",
	"tamin.ir",
	"tsetmc.com",
	"codal.ir",
	"fipiran.com",
	"seo.ir",
	"cbi.ir",
	"sci.org.ir",
	"esam.ir",
	"technolife.ir",
	"kalatik.com",
	"meghdadit.com",
	"lioncomputer.com",
	"fafait.net",
	"banimode.com",
	"khanoumi.com",
	"modiseh.com",
	"okala.com",
	"digikala.ir",
	"snapp.market",
	"pinwork.ir",
	"achareh.co",
	"ostadkar.ir",
	"kilid.com",
	"shabesh.com",
	"bama.ir",
	"hamrah-mechanic.com",
	"khodro45.com",
	"ikco.ir",
	"saipacorp.com",
	"irankhodro.ir",
	"snappdoctor.ir",
	"doctoreto.com",
	"paziresh24.com",
	"nobat.ir",
	"darmankade.com",
	"tebna.ir",
	"irannovin.ir",
	"shecan.ir",
	"403.online",
	"radar.game",
	"begzar.ir",
	"electro.ir",
	"403.ir",
	"dns.ir",
	"nic.ir",
	"irnic.ir",
	"ito.gov.ir",
	"apple.com",
	"icloud.com",
	"microsoft.com",
	"office.com",
	"live.com",
	"outlook.com",
	"bing.com",
	"xbox.com",
	"google.com",
	"gstatic.com",
	"googleapis.com",
	"android.com",
	"chromebook.com",
	"withgoogle.com",
	"lg.com",
	"sony.com",
	"panasonic.com",
	"toshiba.com",
	"sharp.jp",
	"hitachi.com",
	"fujitsu.com",
	"nec.com",
	"asus.com",
	"acer.com",
	"lenovo.com",
	"dell.com",
	"hp.com",
	"hpe.com",
	"msi.com",
	"gigabyte.com",
	"asrock.com",
	"razer.com",
	"corsair.com",
	"logitech.com",
	"steelseries.com",
	"hyperx.com",
	"kingston.com",
	"crucial.com",
	"sandisk.com",
	"westerndigital.com",
	"seagate.com",
	"micron.com",
	"skhynix.com",
	"intel.com",
	"amd.com",
	"nvidia.com",
	"qualcomm.com",
	"mediatek.com",
	"arm.com",
	"broadcom.com",
	"marvell.com",
	"ti.com",
	"nxp.com",
	"st.com",
	"infineon.com",
	"analog.com",
	"microchip.com",
	"renesas.com",
	"onsemi.com",
	"nordicsemi.com",
	"espressif.com",
	"arduino.cc",
	"raspberrypi.com",
	"xiaomi.com",
	"mi.com",
	"oppo.com",
	"vivo.com",
	"oneplus.com",
	"realme.com",
	"huawei.com",
	"honor.com",
	"motorola.com",
	"nokia.com",
	"nothing.tech",
	"fairphone.com",
	"garmin.com",
	"fitbit.com",
	"canon.com",
	"nikon.com",
	"fujifilm.com",
	"olympus-global.com",
	"leica-camera.com",
	"gopro.com",
	"dji.com",
	"insta360.com",
	"bose.com",
	"sennheiser.com",
	"jbl.com",
	"harman.com",
	"sonos.com",
	"bang-olufsen.com",
	"audio-technica.com",
	"shure.com",
	"cisco.com",
	"juniper.net",
	"arista.com",
	"fortinet.com",
	"paloaltonetworks.com",
	"checkpoint.com",
	"ubiquiti.com",
	"ui.com",
	"mikrotik.com",
	"tp-link.com",
	"netgear.com",
	"dlink.com",
	"linksys.com",
	"synology.com",
	"qnap.com",
	"asustor.com",
	"philips.com",
	"siemens.com",
	"bosch.com",
	"ge.com",
	"honeywell.com",
	"schneider-electric.com",
	"abb.com",
	"eaton.com",
	"emerson.com",
	"rockwellautomation.com",
	"3m.com",
	"dow.com",
	"dupont.com",
	"basf.com",
	"bayer.com",
	"pfizer.com",
	"novartis.com",
	"roche.com",
	"merck.com",
	"sanofi.com",
	"astrazeneca.com",
	"gsk.com",
	"jnj.com",
	"abbott.com",
	"medtronic.com",
	"siemens-healthineers.com",
	"zeiss.com",
	"leica-microsystems.com",
	"thermofisher.com",
	"agilent.com",
	"waters.com",
	"shimadzu.com",
	"keysight.com",
	"tek.com",
	"rohde-schwarz.com",
	"ni.com",
	"fluke.com",
	"omron.com",
	"fanuc.com",
	"yaskawa.com",
	"mitsubishielectric.com",
	"kuka.com",
	"universal-robots.com",
	"bostondynamics.com",
	"asml.com",
	"tsmc.com",
	"umc.com",
	"globalfoundries.com",
	"smics.com",
	"appliedmaterials.com",
	"lamresearch.com",
	"kla.com",
	"synopsys.com",
	"cadence.com",
	"mentor.com",
	"ansys.com",
	"altair.com",
	"dassaultsystemes.com",
	"3ds.com",
	"ptc.com",
	"autodesk.com",
	"hexagon.com",
	"trimble.com",
	"bentley.com",
	"nemetschek.com",
	"digikey.com",
	"mouser.com",
	"newark.com",
	"rs-online.com",
	"farnell.com",
	"jlcpcb.com",
	"pcbway.com",
	"seeedstudio.com",
	"adafruit.com",
	"sparkfun.com",
	"pololu.com",
	"robotshop.com",
	"mcmaster.com",
	"grainger.com",
	"fastenal.com",
	"misumi-ec.com",
	"toyota.com",
	"honda.com",
	"nissanusa.com",
	"nissan-global.com",
	"mazda.com",
	"subaru.com",
	"suzuki.com",
	"mitsubishi-motors.com",
	"kia.com",
	"genesis.com",
	"ford.com",
	"chevrolet.com",
	"gm.com",
	"gmc.com",
	"cadillac.com",
	"buick.com",
	"chrysler.com",
	"dodge.com",
	"jeep.com",
	"ramtrucks.com",
	"tesla.com",
	"rivian.com",
	"lucidmotors.com",
	"polestar.com",
	"volvocars.com",
	"volkswagen.com",
	"vw.com",
	"audi.com",
	"bmw.com",
	"mercedes-benz.com",
	"porsche.com",
	"opel.com",
	"skoda-auto.com",
	"seat.com",
	"cupraofficial.com",
	"peugeot.com",
	"renault.com",
	"citroen.com",
	"fiat.com",
	"alfaromeo.com",
	"maserati.com",
	"ferrari.com",
	"lamborghini.com",
	"mclaren.com",
	"astonmartin.com",
	"rolls-roycemotorcars.com",
	"jaguar.com",
	"landrover.com",
	"yamaha-motor.com",
	"kawasaki.com",
	"ducati.com",
	"harley-davidson.com",
	"triumphmotorcycles.com",
	"ktm.com",
	"aprilia.com",
	"michelin.com",
	"bridgestone.com",
	"goodyear.com",
	"continental.com",
	"pirelli.com",
	"hankooktire.com",
	"yokohama-online.com",
	"toyo.com",
	"denso.com",
	"zf.com",
	"magna.com",
	"valeo.com",
	"borgwarner.com",
	"aptiv.com",
	"lear.com",
	"faurecia.com",
	"boeing.com",
	"airbus.com",
	"lockheedmartin.com",
	"northropgrumman.com",
	"spacex.com",
	"nasa.gov",
	"esa.int",
	"jaxa.jp",
	"dhl.com",
	"fedex.com",
	"ups.com",
	"usps.com",
	"royalmail.com",
	"dpd.com",
	"aramex.com",
	"maersk.com",
	"msc.com",
	"cma-cgm.com",
	"hapag-lloyd.com",
	"cat.com",
	"deere.com",
	"komatsu.com",
	"hitachicm.com",
	"volvoce.com",
	"liebherr.com",
	"scania.com",
	"volvotrucks.com",
	"daimlertruck.com",
	"man.eu",
	"iveco.com",
	"paccar.com",
	"cummins.com",
	"att.com",
	"t-mobile.com",
	"vodafone.com",
	"orange.com",
	"telefonica.com",
	"deutschetelekom.com",
	"telekom.com",
	"bt.com",
	"ee.co.uk",
	"o2.co.uk",
	"three.co.uk",
	"virginmedia.com",
	"comcast.com",
	"xfinity.com",
	"charter.com",
	"spectrum.com",
	"cox.com",
	"centurylink.com",
	"lumen.com",
	"frontier.com",
	"bell.ca",
	"rogers.com",
	"telus.com",
	"shaw.ca",
	"telstra.com.au",
	"optus.com.au",
	"docomo.ne.jp",
	"softbank.jp",
	"kddi.com",
	"au.com",
	"sktelecom.com",
	"kt.com",
	"chinamobileltd.com",
	"singtel.com",
	"starhub.com",
	"m1.com.sg",
	"ais.th",
	"truecorp.co.th",
	"telkomsel.com",
	"globe.com.ph",
	"airtel.in",
	"jio.com",
	"etisalat.ae",
	"du.ae",
	"ooredoo.com",
	"stc.com.sa",
	"zain.com",
	"turkcell.com.tr",
	"turktelekom.com.tr",
	"swisscom.ch",
	"sunrise.ch",
	"salt.ch",
	"kpn.com",
	"telenet.be",
	"bouyguestelecom.fr",
	"sfr.fr",
	"free.fr",
	"tim.it",
	"windtre.it",
	"fastweb.it",
	"movistar.es",
	"masmovil.es",
	"ericsson.com",
	"salesforce.com",
	"oracle.com",
	"sap.com",
	"ibm.com",
	"workday.com",
	"servicenow.com",
	"snowflake.com",
	"databricks.com",
	"twilio.com",
	"sendgrid.com",
	"mailchimp.com",
	"klaviyo.com",
	"convertkit.com",
	"activecampaign.com",
	"postmarkapp.com",
	"mailgun.com",
	"zoho.com",
	"box.com",
	"dropbox.com",
	"sync.com",
	"1password.com",
	"bitwarden.com",
	"dashlane.com",
	"lastpass.com",
	"okta.com",
	"auth0.com",
	"onelogin.com",
	"duo.com",
	"yubico.com",
	"pagerduty.com",
	"opsgenie.com",
	"pingdom.com",
	"gtmetrix.com",
	"webpagetest.org",
	"browserstack.com",
	"saucelabs.com",
	"typeform.com",
	"surveymonkey.com",
	"jotform.com",
	"tally.so",
	"calendly.com",
	"cal.com",
	"doodle.com",
	"loom.com",
	"whimsical.com",
	"lucidchart.com",
	"draw.io",
	"diagrams.net",
	"excalidraw.com",
	"obsidian.md",
	"evernote.com",
	"todoist.com",
	"ticktick.com",
	"any.do",
	"basecamp.com",
	"harvest.com",
	"toggl.com",
	"clockify.me",
	"zapier.com",
	"make.com",
	"ifttt.com",
	"n8n.io",
	"segment.com",
	"mixpanel.com",
	"amplitude.com",
	"posthog.com",
	"plausible.io",
	"fathom.com",
	"matomo.org",
	"hotjar.com",
	"clarity.microsoft.com",
	"fullstory.com",
	"adobe.com",
	"sketch.com",
	"zeplin.io",
	"lottiefiles.com",
	"rive.app",
	"unity.com",
	"unrealengine.com",
	"godotengine.org",
	"blender.org",
	"gimp.org",
	"krita.org",
	"inkscape.org",
	"audacityteam.org",
	"obsproject.com",
	"videolan.org",
	"kodi.tv",
	"handbrake.fr",
	"ffmpeg.org",
	"7-zip.org",
	"notepad-plus-plus.org",
	"mozilla.org",
	"firefox.com",
	"thunderbird.net",
	"visa.com",
	"mastercard.com",
	"americanexpress.com",
	"discover.com",
	"paypal.com",
	"stripe.com",
	"squareup.com",
	"adyen.com",
	"wise.com",
	"revolut.com",
	"monzo.com",
	"n26.com",
	"klarna.com",
	"affirm.com",
	"plaid.com",
	"tradingview.com",
	"investing.com",
	"morningstar.com",
	"nasdaq.com",
	"nyse.com",
	"londonstockexchange.com",
	"euronext.com",
	"jpmorganchase.com",
	"bankofamerica.com",
	"wellsfargo.com",
	"citigroup.com",
	"goldmansachs.com",
	"morganstanley.com",
	"blackrock.com",
	"vanguard.com",
	"fidelity.com",
	"schwab.com",
	"hsbc.com",
	"barclays.co.uk",
	"lloydsbank.com",
	"natwest.com",
	"ubs.com",
	"db.com",
	"bnpparibas.com",
	"ing.com",
	"santander.com",
	"bbva.com",
	"allianz.com",
	"axa.com",
	"zurich.com",
	"prudential.com",
	"metlife.com",
	"aig.com",
	"amazon.com",
	"ebay.com",
	"walmart.com",
	"target.com",
	"bestbuy.com",
	"costco.com",
	"homedepot.com",
	"lowes.com",
	"ikea.com",
	"wayfair.com",
	"etsy.com",
	"aliexpress.com",
	"alibaba.com",
	"asos.com",
	"zalando.com",
	"zara.com",
	"hm.com",
	"uniqlo.com",
	"nike.com",
	"adidas.com",
	"puma.com",
	"underarmour.com",
	"newbalance.com",
	"asics.com",
	"reebok.com",
	"lululemon.com",
	"patagonia.com",
	"thenorthface.com",
	"columbia.com",
	"levi.com",
	"gap.com",
	"macys.com",
	"nordstrom.com",
	"sephora.com",
	"tesco.com",
	"carrefour.com",
	"aldi.com",
	"lidl.com",
	"rakuten.co.jp",
	"mercadolibre.com",
	"booking.com",
	"airbnb.com",
	"expedia.com",
	"hotels.com",
	"agoda.com",
	"tripadvisor.com",
	"trivago.com",
	"kayak.com",
	"skyscanner.net",
	"marriott.com",
	"hilton.com",
	"hyatt.com",
	"ihg.com",
	"accor.com",
	"wyndhamhotels.com",
	"fourseasons.com",
	"delta.com",
	"united.com",
	"aa.com",
	"southwest.com",
	"lufthansa.com",
	"britishairways.com",
	"airfrance.com",
	"klm.com",
	"emirates.com",
	"qatarairways.com",
	"etihad.com",
	"turkishairlines.com",
	"singaporeair.com",
	"ana.co.jp",
	"jal.co.jp",
	"cathaypacific.com",
	"qantas.com",
	"ryanair.com",
	"easyjet.com",
	"uber.com",
	"starbucks.com",
	"mcdonalds.com",
	"kfc.com",
	"dominos.com",
	"britannica.com",
	"wikipedia.org",
	"wikimedia.org",
	"wiktionary.org",
	"wikidata.org",
	"wikisource.org",
	"archive.org",
	"gutenberg.org",
	"openlibrary.org",
	"worldcat.org",
	"loc.gov",
	"bl.uk",
	"bnf.fr",
	"europeana.eu",
	"dp.la",
	"coursera.org",
	"edx.org",
	"udemy.com",
	"khanacademy.org",
	"udacity.com",
	"pluralsight.com",
	"codecademy.com",
	"datacamp.com",
	"brilliant.org",
	"duolingo.com",
	"quizlet.com",
	"chegg.com",
	"overleaf.com",
	"mathworks.com",
	"wolframalpha.com",
	"wolfram.com",
	"desmos.com",
	"geogebra.org",
	"symbolab.com",
	"photomath.com",
	"mathway.com",
	"weather.com",
	"accuweather.com",
	"windy.com",
	"ventusky.com",
	"yr.no",
	"timeanddate.com",
	"worldometers.info",
	"flightradar24.com",
	"flightaware.com",
	"marinetraffic.com",
	"openstreetmap.org",
	"mapbox.com",
	"carto.com",
	"esri.com",
	"here.com",
	"tomtom.com",
	"strava.com",
	"komoot.com",
	"alltrails.com",
	"myfitnesspal.com",
	"webmd.com",
	"mayoclinic.org",
	"healthline.com",
	"clevelandclinic.org",
	"hopkinsmedicine.org",
	"medlineplus.gov",
	"un.org",
	"worldbank.org",
	"imf.org",
	"oecd.org",
	"weforum.org",
	"noaa.gov",
	"usgs.gov",
	"nist.gov",
	"usa.gov",
	"gov.uk",
	"europa.eu",
	"canada.ca",
	"australia.gov.au",
	"japan.go.jp",
	"gov.sg",
	"tradingeconomics.com",
	"statista.com",
	"ourworldindata.org",
	"gapminder.org",
	"numbeo.com",
	"xe.com",
	"oanda.com",
	"deepl.com",
	"translate.google.com",
	"grammarly.com",
	"quillbot.com",
	"linguee.com",
	"reverso.net",
	"wordreference.com",
	"merriam-webster.com",
	"dictionary.com",
	"oxfordlearnersdictionaries.com",
	"thesaurus.com",
	"fonts.google.com",
	"fonts.googleapis.com",
	"fonts.gstatic.com",
	"use.typekit.net",
	"typekit.com",
	"fontshare.com",
	"dafont.com",
	"fontsquirrel.com",
	"unsplash.com",
	"pexels.com",
	"pixabay.com",
	"freepik.com",
	"flaticon.com",
	"thenounproject.com",
	"svgrepo.com",
	"undraw.co",
	"behance.net",
	"dribbble.com",
	"awwwards.com",
	"producthunt.com",
	"news.ycombinator.com",
	"ycombinator.com",
	"crunchbase.com",
	"angel.co",
	"wellfound.com",
	"glassdoor.com",
	"indeed.com",
	"monster.com",
	"fiverr.com",
	"upwork.com",
	"toptal.com",
	"freelancer.com",
	"lichess.org",
	"chess24.com",
	"formula1.com",
	"motogp.com",
	"fifa.com",
	"uefa.com",
	"olympics.com",
	"nba.com",
	"nfl.com",
	"mlb.com",
	"nhl.com",
	"espn.com",
	"transfermarkt.com",
	"sofascore.com",
	"flashscore.com",
	"livescore.com",
	"gsmarena.com",
	"notebookcheck.net",
	"rtings.com",
	"ifixit.com",
	"tomshardware.com",
	"anandtech.com",
	"pcmag.com",
	"techradar.com",
	"tomsguide.com",
	"cnet.com",
	"zdnet.com",
	"howtogeek.com",
	"makeuseof.com",
	"hackaday.com",
	"instructables.com",
	"thingiverse.com",
	"printables.com",
	"makerworld.com",
	"newegg.com",
	"microcenter.com",
	"bhphotovideo.com",
	"adorama.com",
	"thomann.de",
	"discogs.com",
	"last.fm",
	"musescore.com",
	"allmusic.com",
	"imdb.com",
	"letterboxd.com",
	"goodreads.com",
	"themoviedb.org",
	"thetvdb.com",
	"shopify.com",
	"woocommerce.com",
	"magento.com",
	"prestashop.com",
	"opencart.com",
	"bigcommerce.com",
	"wix.com",
	"squarespace.com",
	"webflow.com",
	"framer.com",
	"carrd.co",
	"ghost.org",
	"wordpress.org",
	"wordpress.com",
	"substack.com",
	"medium.com",
	"dev.to",
	"hashnode.com",
	"readthedocs.io",
	"readthedocs.org",
	"gitbook.com",
	"mintlify.com",
	"docusaurus.io",
	"mkdocs.org",
	"sphinx-doc.org",
	"doxygen.nl",
	"javadoc.io",
	"typedoc.org",
	"rustdoc.org",
	"pkg.dev",
	"docs.rs",
	"docs.python.org",
	"docs.github.com",
	"docs.docker.com",
	"docs.oracle.com",
	"docs.aws.amazon.com",
	"cloud.google.com",
	"azure.microsoft.com",
	"aws.amazon.com",
	"dns.google",
	"dns.quad9.net",
	"doh.opendns.com",
	"whois.icann.org",
	"rdap.org",
	"arin.net",
	"ripe.net",
	"apnic.net",
	"lacnic.net",
	"afrinic.net",
	"peeringdb.com",
	"pch.net",
	"root-servers.org",
	"verisign.com",
	"pir.org",
	"sentry-cdn.com",
	"algolia.com",
	"algolianet.com",
	"meilisearch.com",
	"typesense.org",
	"opensearch.org",
	"grafana.net",
	"kibana.org",
	"fluentd.org",
	"fluentbit.io",
	"logstash.net",
	"jaegertracing.io",
	"opentelemetry.io",
	"zipkin.io",
	"keycloak.org",
	"dexidp.io",
	"ory.sh",
	"supertokens.com",
	"clerk.com",
	"stytch.com",
	"descope.com",
	"workos.com",
	"frontegg.com",
	"fusionauth.io",
	"launchdarkly.com",
	"split.io",
	"flagsmith.com",
	"unleash.io",
	"statsig.com",
	"growthbook.io",
	"configcat.com",
	"appconfig.io",
	"retool.com",
	"appsmith.com",
	"tooljet.com",
	"budibase.com",
	"nocodb.com",
	"baserow.io",
	"directus.io",
	"strapi.io",
	"sanity.io",
	"contentful.com",
	"prismic.io",
	"storyblok.com",
	"hygraph.com",
	"datocms.com",
	"payloadcms.com",
	"medusajs.com",
	"saleor.io",
	"vendure.io",
	"bagisto.com",
	"sylius.com",
	"spreecommerce.org",
	"shopware.com",
	"vtiger.com",
	"odoo.com",
	"erpnext.com",
	"frappe.io",
	"metabase.com",
	"superset.apache.org",
	"redash.io",
	"lightdash.com",
	"looker.com",
	"tableau.com",
	"powerbi.microsoft.com",
	"qlik.com",
	"domo.com",
	"sisense.com",
	"thoughtspot.com",
	"hex.tech",
	"deepnote.com",
	"observable.com",
	"prefect.io",
	"airflow.apache.org",
	"dagster.io",
	"luigi.readthedocs.io",
	"temporal.io",
	"cadenceworkflow.io",
	"ray.io",
	"dask.org",
	"spark.apache.org",
	"flink.apache.org",
	"kafka.apache.org",
	"rabbitmq.com",
	"nats.io",
	"zeromq.org",
	"nanomsg.org",
	"grpc.io",
	"protobuf.dev",
	"thrift.apache.org",
	"avro.apache.org",
	"parquet.apache.org",
	"arrow.apache.org",
	"iceberg.apache.org",
	"delta.io",
	"hudi.apache.org",
	"trino.io",
	"prestodb.io",
	"starrocks.io",
	"doris.apache.org",
	"pinot.apache.org",
	"druid.apache.org",
	"greenplum.org",
	"timescaledb.com",
	"citusdata.com",
	"vitess.io",
	"tidb.io",
	"ydb.tech",
	"tarantool.io",
	"foundationdb.org",
	"etcd.io",
	"zookeeper.apache.org",
	"rocksdb.org",
	"leveldb.org",
	"lmdb.tech",
	"badgerdb.io",
	"bbolt.io",
	"pebble.io",
	"tikv.org",
	"caddy.community",
	"konghq.com",
	"tyk.io",
	"krakend.io",
	"apisix.apache.org",
	"traefik.com",
	"haproxy.com",
	"varnish-cache.org",
	"squid-cache.org",
	"ats.apache.org",
	"trafficserver.apache.org",
	"coredns.io",
	"unbound.net",
	"bind9.net",
	"powerdns.com",
	"knot-dns.cz",
	"openssh.com",
	"dropbear.nl",
	"putty.org",
	"winscp.net",
	"filezilla-project.org",
	"cyberduck.io",
	"rclone.org",
	"restic.net",
	"borgbackup.org",
	"duplicati.com",
	"syncthing.net",
	"nextcloud.com",
	"owncloud.com",
	"seafile.com",
	"immich.app",
	"photoprism.app",
	"jellyfin.org",
	"plex.tv",
	"emby.media",
	"navidrome.org",
	"home-assistant.io",
	"openhab.org",
	"domoticz.com",
	"esphome.io",
	"tasmota.github.io",
	"zigbee2mqtt.io",
	"mosquitto.org",
	"emqx.io",
	"hivemq.com",
	"vernemq.com",
	"nodered.org",
	"grafana.org",
	"zabbix.com",
	"nagios.org",
	"icinga.com",
	"librenms.org",
	"observium.org",
	"netdata.cloud",
	"checkmk.com",
	"prtg.paessler.com",
	"solarwinds.com",
	"manageengine.com",
	"teamviewer.com",
	"anydesk.com",
	"rustdesk.com",
	"parsec.app",
	"moonlight-stream.org",
	"nomachine.com",
	"realvnc.com",
	"tightvnc.com",
	"tigervnc.org",
	"xrdp.org",
	"virtualbox.org",
	"vmware.com",
	"proxmox.com",
	"xcp-ng.org",
	"qemu.org",
	"kvm-project.org",
	"libvirt.org",
	"lxc.linuxcontainers.org",
	"canonical.com",
	"redhat.com",
	"suse.com",
	"oraclelinux.com",
	"freebsd.org",
	"openbsd.org",
	"netbsd.org",
	"dragonflybsd.org",
	"truenas.com",
	"unraid.net",
	"openmediavault.org",
	"opnsense.org",
	"pfsense.org",
	"openwrt.org",
	"vyos.io",
	"frrouting.org",
	"bird.network.cz",
	"gobgp.org",
	"exabgp.org",
	"netboxlabs.com",
	"nautobot.com",
	"ipfabric.io",
	"nmap.org",
	"wireshark.org",
	"tcpdump.org",
	"zeek.org",
	"suricata.io",
	"snort.org",
	"wazuh.com",
	"ossec.net",
	"falco.org",
	"trivy.dev",
	"aquasec.com",
	"anchore.com",
	"clair.io",
	"crowdstrike.com",
	"sentinelone.com",
	"sophos.com",
	"eset.com",
	"kaspersky.com",
	"bitdefender.com",
	"malwarebytes.com",
	"avast.com",
	"avg.com",
	"clamav.net",
	"virustotal.com",
	"hybrid-analysis.com",
	"any.run",
	"urlscan.io",
	"phishtank.org",
	"spamhaus.org",
	"abuseipdb.com",
	"greynoise.io",
	"recordedfuture.com",
	"rapid7.com",
	"tenable.com",
	"qualys.com",
	"nessus.org",
	"metasploit.com",
	"kali.org",
	"parrotsec.org",
	"tails.net",
	"whonix.org",
	"qubes-os.org",
	"grapheneos.org",
	"calyxos.org",
	"lineageos.org",
	"f-droid.org",
}

// Verified Cloudflare MASQUE IPv6 anycast seeds (H2 & H3 over IPv6 bypass IPv4 SNI blocks on many mobile carriers).
var mciMasqueIPv6Subnets = []string{
	"2606:4700:d0::a29f:c6b7",
	"2606:4700:d0::a29f:c001",
	"2606:4700:d1::a29f:c001",
	"2606:4700:d0::a29f:c101",
	"2606:4700:103::1",
	"2606:4700:d0::a29f:c7b7",
	"2606:4700:d0::a29f:c772",
	"2606:4700:d1::a29f:c101",
	"2606:4700:103::2",
	"2606:4700:103::3",
	"2606:4700:103::4",
	"2606:4700:d0::a29f:c601",
	"2606:4700:d0::a29f:c6ce",
	"2606:4700:d0::a29f:c301",
	"2606:4700:d1::a29f:c601",
	"2606:4700:d1::a29f:c002",
	"2606:4700:d0::a29f:c002",
	"2606:4700:d0::a29f:c102",
	"2606:4700:d0::a29f:c201",
	"2606:4700:d0::a29f:c401",
	"2606:4700:d0::a29f:c501",
	"2606:4700:d0::a29f:c701",
	"2606:4700:d0::a29f:c602",
	"2606:4700:d0::a29f:c702",
	"2606:4700:d1::a29f:c201",
	"2606:4700:d1::a29f:c301",
	"2606:4700:d1::a29f:c501",
	"2606:4700:d1::a29f:c701",
	"2606:4700:103::5",
	"2606:4700:103::6",
	"2606:4700::6810:1",
	"2606:4700::6810:84e5",
	"2606:4700::6811:1",
	"2606:4700::6812:2a1",
	"2606:4700::ac40:9b01",
	"2606:4700::ac43:1",
}

var aetherMasquePins = []string{
	"eb591b36ab26ba617e98371918c10bcdeae3742db6e76543f94be524dce1d555",
	"2a38b69b256696c09a11fbf1474fe3902363633ab00dd9c297b2de649b72d72e",
	"3fbb1d7452d32b3881eb4b5d48421445b6b9d8f5225959f033532d502637b040",
}

// Verified Cloudflare MASQUE gateways & diverse official anycast subnets.
var mciMasqueSubnets = []string{
	"162.159.199.186",
	"162.159.198.183",
	"162.159.198.206",
	"162.159.198.2",
	"162.159.199.2",
	"162.159.198.226",
	"162.159.198.125",
	"162.159.198.72",
	"162.159.199.87",
	"162.159.199.117",
	"162.159.199.48",
	"162.159.198.1",
	"162.159.197.2",
	"162.159.196.1",
	"162.159.198.111",
	"162.159.199.161",
	"188.114.97.3",
	"104.28.214.161",
	"162.159.199.188",
	"162.159.199.187",
	"162.159.198.198",
	"162.159.199.192",
	"162.159.198.193",
	"162.159.199.46",
	"162.159.199.13",
	"162.159.192.1",
	"162.159.192.2",
	"162.159.192.8",
	"162.159.193.1",
	"162.159.193.5",
	"162.159.194.1",
	"162.159.195.1",
	"162.159.195.15",
	"162.159.196.5",
	"162.159.197.4",
	"188.114.96.1",
	"188.114.96.3",
	"188.114.96.12",
	"188.114.97.1",
	"188.114.97.7",
	"188.114.98.1",
	"188.114.98.12",
	"188.114.99.1",
	"188.114.99.5",
	"162.159.135.42",
	"162.159.136.42",
	"162.159.137.42",
	"162.159.138.42",
	"162.159.204.2",
	"104.28.212.161",
	"104.28.215.161",
	"162.159.192.15",
	"162.159.192.42",
	"162.159.192.104",
	"162.159.192.188",
	"162.159.193.14",
	"162.159.193.66",
	"162.159.193.144",
	"162.159.194.28",
	"162.159.194.96",
	"162.159.195.32",
	"162.159.195.112",
	"162.159.195.190",
	"162.159.196.48",
	"162.159.196.128",
	"162.159.197.32",
	"162.159.197.116",
	"162.159.198.24",
	"162.159.198.96",
	"162.159.198.152",
	"162.159.198.240",
	"162.159.199.28",
	"162.159.199.68",
	"162.159.199.138",
	"162.159.199.224",
	"188.114.96.24",
	"188.114.96.64",
	"188.114.96.140",
	"188.114.97.20",
	"188.114.97.80",
	"188.114.97.160",
	"188.114.98.32",
	"188.114.98.88",
	"188.114.98.176",
	"188.114.99.24",
	"188.114.99.84",
	"188.114.99.168",
	"104.16.0.6",
	"104.16.123.96",
	"104.16.132.229",
	"104.17.148.22",
	"104.17.175.85",
	"104.18.0.6",
	"104.18.2.161",
	"104.18.25.120",
	"104.19.148.10",
	"104.20.45.22",
	"104.21.64.15",
	"104.22.18.90",
	"104.24.4.6",
	"104.25.12.34",
	"104.26.8.14",
	"104.27.160.20",
	"172.64.32.10",
	"172.64.148.10",
	"172.64.155.1",
	"172.65.16.24",
	"172.66.40.18",
	"172.67.128.42",
	"141.101.64.15",
	"141.101.112.40",
	"108.162.192.12",
	"108.162.208.34",
	"198.41.128.18",
	"198.41.200.42",
	"190.93.240.20",
	"197.234.240.12",
	"173.245.48.24",
	"131.0.72.16",
	"103.21.244.10",
	"103.22.200.12",
	"103.31.4.18",
}

var mciMasqueEndpoints = []string{
	"162.159.199.186:443",
	"162.159.198.183:443",
	"162.159.198.206:443",
	"162.159.198.2:443",
	"162.159.199.2:443",
	"162.159.198.226:443",
	"162.159.198.125:443",
	"162.159.198.72:443",
	"162.159.199.87:443",
	"162.159.199.117:443",
	"162.159.199.48:443",
	"162.159.198.111:443",
	"162.159.199.161:443",
	"188.114.97.3:443",
	"104.28.214.161:443",
	"162.159.199.188:443",
	"162.159.199.187:443",
	"162.159.198.198:443",
	"162.159.199.192:443",
	"162.159.198.193:443",
	"162.159.192.1:443",
	"162.159.193.1:443",
	"162.159.195.1:443",
	"162.159.196.1:443",
	"162.159.197.2:443",
	"188.114.96.3:443",
	"188.114.98.1:443",
	"188.114.99.5:443",
	"104.16.123.96:443",
	"104.17.148.22:443",
	"104.18.2.161:443",
	"104.24.4.6:443",
	"172.64.155.1:443",
	"172.67.128.42:443",
	"141.101.64.15:443",
	"108.162.192.12:443",
	"198.41.128.18:443",
	"162.159.199.186:8443",
	"162.159.198.183:8443",
	"162.159.198.206:4443",
	"162.159.198.2:8095",
	"162.159.199.2:8443",
	"162.159.198.111:8443",
	"162.159.199.161:4443",
	"188.114.97.3:8095",
	"162.159.192.1:8443",
	"162.159.198.198:4443",
	"104.16.132.229:8443",
	"104.18.0.6:4443",
	"172.64.148.10:8095",
}

// WarpAccountInfo holds Cloudflare WARP WireGuard credentials obtained via Cloudflare registration API.
type WarpAccountInfo struct {
	DeviceID       string `json:"device_id"`
	PrivateKey     string `json:"private_key"`
	PublicKey      string `json:"public_key"`
	PeerPublicKey  string `json:"peer_public_key"`
	IPv4           string `json:"ipv4"`
	IPv6           string `json:"ipv6"`
	Reserved       []int  `json:"reserved"`
	RegistrationOk bool   `json:"registration_ok"`
	StatusNote     string `json:"status_note"`
}

func isAllowedMasquePort(port string) bool {
	return port == "443" || port == "8443" || port == "4443" || port == "8095"
}

// normalizeAetherCustomMaskEndpoint strictly preserves ANY valid custom port (1..65535) for user-entered endpoints.
func normalizeAetherCustomMaskEndpoint(raw string) string {
	ep := strings.TrimSpace(raw)
	if ep == "" {
		return ""
	}
	if h, p, err := net.SplitHostPort(ep); err == nil {
		cleanH := strings.Trim(strings.TrimSpace(h), "[]")
		if cleanH == "" {
			return ""
		}
		if pn, pErr := strconv.Atoi(strings.TrimSpace(p)); pErr == nil && pn >= 1 && pn <= 65535 {
			return net.JoinHostPort(cleanH, strconv.Itoa(pn))
		}
		return net.JoinHostPort(cleanH, "443")
	}
	cleanH := strings.Trim(ep, "[]")
	if ip := net.ParseIP(cleanH); ip != nil {
		return net.JoinHostPort(ip.String(), "443")
	}
	return net.JoinHostPort(cleanH, "443")
}

// normalizeAetherMaskEndpoint normalizes IP/IP:port strictly for TLS/TCP MASQUE (never rewrites :443 to UDP :894).
func normalizeAetherMaskEndpoint(raw string) string {
	ep := strings.TrimSpace(raw)
	if ep == "" {
		return ""
	}
	if h, p, err := net.SplitHostPort(ep); err == nil {
		cleanH := strings.Trim(strings.TrimSpace(h), "[]")
		if cleanH == "" {
			return ""
		}
		if isAllowedMasquePort(p) {
			return net.JoinHostPort(cleanH, p)
		}
		return net.JoinHostPort(cleanH, "443")
	}
	cleanH := strings.Trim(ep, "[]")
	if ip := net.ParseIP(cleanH); ip != nil {
		return net.JoinHostPort(ip.String(), "443")
	}
	return net.JoinHostPort(cleanH, "443")
}

// normalizeAetherUdpEndpoint normalizes IP/IP:port strictly for UDP WireGuard (:443 maps to UDP ports 2408/894).
func normalizeAetherUdpEndpoint(raw string) string {
	ep := strings.TrimSpace(raw)
	if ep == "" {
		return ""
	}
	if h, p, err := net.SplitHostPort(ep); err == nil {
		cleanH := strings.Trim(strings.TrimSpace(h), "[]")
		if cleanH == "" {
			return ""
		}
		if p == "443" {
			if cleanH == "162.159.198.1" || cleanH == "162.159.198.2" {
				return "162.159.192.1:2408"
			}
			return net.JoinHostPort(cleanH, "894")
		}
		if p == "" {
			return net.JoinHostPort(cleanH, "2408")
		}
		return net.JoinHostPort(cleanH, p)
	}
	cleanH := strings.Trim(ep, "[]")
	if ip := net.ParseIP(cleanH); ip != nil {
		return net.JoinHostPort(ip.String(), "2408")
	}
	return net.JoinHostPort(cleanH, "2408")
}

// normalizeWarpEndpoint preserves test compatibility while delegating to UDP endpoint normalization.
func normalizeWarpEndpoint(raw string) string {
	return normalizeAetherUdpEndpoint(raw)
}

func isMciWarpRegime(regime string) bool {
	r := strings.ToLower(strings.TrimSpace(regime))
	return r == "auto" || r == "masque" || r == "mci" || r == "extreme" || r == "severe" || r == "blackout"
}

func (e *Engine) mciNetMTU() int {
	if e != nil && strings.EqualFold(strings.TrimSpace(e.profile.Regime), "extreme") {
		return 1200
	}
	return mciWarpMTU
}

type aetherExecutionPlan struct {
	Regime         string
	Proto          string
	Transport      string
	AllowMasque    bool
	AllowWireGuard bool
	PreferMasque   bool
	PreferH2       bool
	PreferH3       bool
	UseGoolWGOverM bool
	UseGoolWGOverW bool
	UseMasqueInM   bool
	SendQuicDecoys bool
}

func resolveAetherMasqueSni(profileSni string) string {
	s := strings.TrimSpace(profileSni)
	if s == "" || strings.EqualFold(s, "cloudflare-dns.com") {
		return defaultMasqueSni
	}
	return s
}

func isIPv6MaskEndpoint(epAddr string) bool {
	h, _, err := net.SplitHostPort(strings.TrimSpace(epAddr))
	cleanH := strings.Trim(strings.TrimSpace(epAddr), "[]")
	if err == nil {
		cleanH = strings.Trim(strings.TrimSpace(h), "[]")
	}
	ip := net.ParseIP(cleanH)
	return ip != nil && ip.To4() == nil
}

// resolveAetherMasqueSniCandidates returns the core 23 whitelisted SNIs + defaults when no custom masque_sni is set.
func resolveAetherMasqueSniCandidates(masqueSni, profileSni string) (candidates []string, isCustom bool) {
	return resolveAetherMasqueSniCandidatesWithDeep(masqueSni, profileSni, false)
}

// resolveAetherMasqueSniCandidatesWithDeep returns either the fast 23 core SNIs (deepSni=false)
// or the full 2,000+ MASQUE SNI whitelist (deepSni=true) unless custom masque_sni overrides it.
func resolveAetherMasqueSniCandidatesWithDeep(masqueSni, profileSni string, deepSni bool) (candidates []string, isCustom bool) {
	trimmed := strings.TrimSpace(masqueSni)
	if trimmed != "" {
		fields := strings.FieldsFunc(trimmed, func(r rune) bool {
			return r == ',' || r == ';' || r == '\n' || r == '\r' || r == ' ' || r == '\t'
		})
		seen := make(map[string]bool, len(fields))
		out := make([]string, 0, len(fields))
		for _, f := range fields {
			s := strings.TrimSpace(f)
			if s == "" {
				continue
			}
			key := strings.ToLower(s)
			if !seen[key] {
				seen[key] = true
				out = append(out, s)
			}
		}
		if len(out) > 0 {
			return out, true
		}
	}

	whitelist := defaultMasqueWhitelistSnis
	if !deepSni && len(whitelist) > defaultCoreMasqueSniCount {
		whitelist = whitelist[:defaultCoreMasqueSniCount]
	}

	seen := make(map[string]bool, len(whitelist)+4)
	out := make([]string, 0, len(whitelist)+4)
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" {
			return
		}
		key := strings.ToLower(s)
		if !seen[key] {
			seen[key] = true
			out = append(out, s)
		}
	}

	primary := resolveAetherMasqueSni(profileSni)
	if primary != "" && !strings.EqualFold(primary, defaultMasqueSni) {
		add(primary)
	}
	add(defaultMasqueSni)
	for _, ws := range whitelist {
		add(ws)
	}
	add(fallbackMasqueSni)
	return out, false
}

func verifyMasquePeerSpki(rawCerts [][]byte, expectedPub *ecdsa.PublicKey) error {
	if len(rawCerts) == 0 {
		return errors.New("empty masque peer certificates")
	}
	cert, err := x509.ParseCertificate(rawCerts[0])
	if err != nil {
		return err
	}
	if expectedPub != nil {
		if ecPub, ok := cert.PublicKey.(*ecdsa.PublicKey); ok && ecPub.Equal(expectedPub) {
			return nil
		}
	}
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	spkiHex := hex.EncodeToString(sum[:])
	for _, pin := range aetherMasquePins {
		if strings.EqualFold(spkiHex, pin) {
			return nil
		}
	}
	return errors.New("masque peer spki mismatch")
}

const (
	masqueSniRankTTL     = 4 * time.Minute
	masqueSniRankFailTTL = 12 * time.Second
)

var (
	masqueGlobalGoodSnisMu sync.Mutex
	masqueGlobalGoodSnis   []string
	masqueProbeWaveSeq     atomic.Uint64
	// Aether v2.5.0: Remember last 8 working MASQUE gateways separately by transport ("h2" / "h3")
	// so an H3-only gateway is never blindly reused on H2.
	masqueGoodGatewaysMu sync.Mutex
	masqueGoodGatewaysH2 []string
	masqueGoodGatewaysH3 []string
)

const maxRememberedAetherGateways = 8

func recordMasqueWorkingGateway(subProto, ep string) {
	clean := normalizeAetherMaskEndpoint(ep)
	if clean == "" {
		return
	}
	masqueGoodGatewaysMu.Lock()
	defer masqueGoodGatewaysMu.Unlock()
	target := &masqueGoodGatewaysH2
	if strings.EqualFold(subProto, "h3") {
		target = &masqueGoodGatewaysH3
	}
	next := make([]string, 0, maxRememberedAetherGateways)
	next = append(next, clean)
	for _, old := range *target {
		if len(next) >= maxRememberedAetherGateways {
			break
		}
		if old != clean {
			next = append(next, old)
		}
	}
	*target = next
}

func getRememberedMasqueGateways(preferH2, preferH3 bool) []string {
	masqueGoodGatewaysMu.Lock()
	defer masqueGoodGatewaysMu.Unlock()
	out := make([]string, 0, maxRememberedAetherGateways*2)
	seen := make(map[string]bool, maxRememberedAetherGateways*2)
	addList := func(list []string) {
		for _, ep := range list {
			if !seen[ep] {
				seen[ep] = true
				out = append(out, ep)
			}
		}
	}
	if preferH2 {
		addList(masqueGoodGatewaysH2)
	}
	if preferH3 {
		addList(masqueGoodGatewaysH3)
	}
	return out
}

func normalizeAetherH3Opener(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "stun":
		return "stun"
	case "quic-v2", "quicv2", "v2":
		return "quic-v2"
	case "off", "none", "false":
		return "off"
	default:
		return "auto"
	}
}

func normalizeAetherNat64Country(raw string) string {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "", "OFF", "NONE", "FALSE":
		return "off"
	case "AUTO":
		return "auto"
	case "NL", "GB", "UK", "FI", "US", "DE":
		if strings.ToUpper(strings.TrimSpace(raw)) == "UK" {
			return "GB"
		}
		return strings.ToUpper(strings.TrimSpace(raw))
	default:
		return "off"
	}
}

func normalizeAetherHandshakeVia(raw string) string {
	clean := strings.TrimSpace(raw)
	if clean == "" || strings.EqualFold(clean, "off") || strings.EqualFold(clean, "none") {
		return ""
	}
	return clean
}

// Aether v2.5.0 public NAT64 prefixes (verified via nat64.net / nat64.xyz).
var aetherNat64Prefixes = map[string]string{
	"NL": "2a00:1098:2b::",
	"GB": "2a00:1098:2c:1::",
	"FI": "2a01:4f9:c010:3f02:64::",
	"US": "2602:fc59:b0:64::",
	"DE": "2a01:4f8:c2c:123f:64::",
}

var aetherNat64AutoOrder = []string{"NL", "GB", "FI", "US"}

func synthesizeNat64Endpoint(ipv4Ep, country string) (string, string, bool) {
	cc := normalizeAetherNat64Country(country)
	if cc == "off" {
		return "", "", false
	}
	if cc == "auto" {
		cc = aetherNat64AutoOrder[int(time.Now().UnixNano()&0x7fffffff)%len(aetherNat64AutoOrder)]
	}
	prefixStr, ok := aetherNat64Prefixes[cc]
	if !ok {
		return "", "", false
	}
	host, port, err := net.SplitHostPort(strings.TrimSpace(ipv4Ep))
	if err != nil {
		return "", "", false
	}
	ip4 := net.ParseIP(strings.Trim(host, "[]")).To4()
	if ip4 == nil {
		return "", "", false
	}
	base, pErr := netip.ParseAddr(prefixStr)
	if pErr != nil || !base.Is6() {
		return "", "", false
	}
	b := base.As16()
	b[12], b[13], b[14], b[15] = ip4[0], ip4[1], ip4[2], ip4[3]
	synth := netip.AddrFrom16(b)
	return net.JoinHostPort(synth.String(), port), cc, true
}

// buildAetherRfc8445StunBindingRequest builds a valid RFC 5389 / RFC 8445 ICE STUN Binding Request
// mimicking voice/video calls so strict carrier DPI permits QUIC/H3 UDP flows past ~15 packets.
func buildAetherRfc8445StunBindingRequest() []byte {
	// 20-byte header + SOFTWARE attr (12 bytes) + PRIORITY attr (8 bytes) = 40 bytes
	pkt := make([]byte, 40)
	pkt[0], pkt[1] = 0x00, 0x01 // Binding Request
	binary.BigEndian.PutUint16(pkt[2:4], 20)
	pkt[4], pkt[5], pkt[6], pkt[7] = 0x21, 0x12, 0xa4, 0x42 // Magic Cookie
	_, _ = rand.Read(pkt[8:20])                             // 96-bit Transaction ID
	// SOFTWARE attribute (0x8022), length 8: "WebRTC\x00\x00"
	binary.BigEndian.PutUint16(pkt[20:22], 0x8022)
	binary.BigEndian.PutUint16(pkt[22:24], 8)
	copy(pkt[24:30], []byte("WebRTC"))
	// PRIORITY attribute (0x0024), length 4: typical host/srflx ICE priority
	binary.BigEndian.PutUint16(pkt[32:34], 0x0024)
	binary.BigEndian.PutUint16(pkt[34:36], 4)
	binary.BigEndian.PutUint32(pkt[36:40], 2122260223)
	return pkt
}

// aetherSocks5UdpConn wraps a local UDP socket bound to a SOCKS5 UDP ASSOCIATE relay
// so Aether v2.5.0 --handshake-via host:port can perform H3/QUIC handshakes via a foreign proxy.
type aetherSocks5UdpConn struct {
	net.PacketConn
	ctrlConn  net.Conn
	relayAddr *net.UDPAddr
}

func (c *aetherSocks5UdpConn) ReadFrom(p []byte) (int, net.Addr, error) {
	buf := make([]byte, len(p)+262)
	for {
		n, _, err := c.PacketConn.ReadFrom(buf)
		if err != nil {
			return 0, nil, err
		}
		if n < 10 || buf[2] != 0x00 { // drop fragmented or truncated SOCKS5 UDP packets
			continue
		}
		var hdrLen int
		var srcIP net.IP
		switch buf[3] {
		case 0x01: // IPv4
			hdrLen = 10
			if n < hdrLen {
				continue
			}
			srcIP = net.IP(append([]byte(nil), buf[4:8]...))
		case 0x04: // IPv6
			hdrLen = 22
			if n < hdrLen {
				continue
			}
			srcIP = net.IP(append([]byte(nil), buf[4:20]...))
		case 0x03: // Domain
			dLen := int(buf[4])
			hdrLen = 7 + dLen
			if n < hdrLen {
				continue
			}
			srcIP = net.ParseIP(string(buf[5 : 5+dLen]))
			if srcIP == nil {
				continue
			}
		default:
			continue
		}
		port := int(binary.BigEndian.Uint16(buf[hdrLen-2 : hdrLen]))
		copied := copy(p, buf[hdrLen:n])
		return copied, &net.UDPAddr{IP: srcIP, Port: port}, nil
	}
}

func (c *aetherSocks5UdpConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	uAddr, ok := addr.(*net.UDPAddr)
	if !ok || uAddr == nil {
		return 0, errors.New("aether socks5 udp requires *net.UDPAddr")
	}
	var hdr []byte
	if ip4 := uAddr.IP.To4(); ip4 != nil {
		hdr = make([]byte, 10)
		hdr[3] = 0x01
		copy(hdr[4:8], ip4)
		binary.BigEndian.PutUint16(hdr[8:10], uint16(uAddr.Port))
	} else {
		ip6 := uAddr.IP.To16()
		if ip6 == nil {
			return 0, errors.New("aether socks5 udp invalid destination ip")
		}
		hdr = make([]byte, 22)
		hdr[3] = 0x04
		copy(hdr[4:20], ip6)
		binary.BigEndian.PutUint16(hdr[20:22], uint16(uAddr.Port))
	}
	pkt := make([]byte, len(hdr)+len(p))
	copy(pkt, hdr)
	copy(pkt[len(hdr):], p)
	if _, err := c.PacketConn.WriteTo(pkt, c.relayAddr); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *aetherSocks5UdpConn) Close() error {
	e1 := c.PacketConn.Close()
	e2 := c.ctrlConn.Close()
	if e1 != nil {
		return e1
	}
	return e2
}

func dialAetherHandshakeViaSocks5Udp(ctx context.Context, rawProxy string) (net.PacketConn, error) {
	clean := strings.TrimSpace(rawProxy)
	clean = strings.TrimPrefix(strings.TrimPrefix(clean, "socks5://"), "socks5h://")
	if _, _, err := net.SplitHostPort(clean); err != nil {
		return nil, err
	}
	d := &net.Dialer{Timeout: 3500 * time.Millisecond}
	ctrl, err := d.DialContext(ctx, "tcp", clean)
	if err != nil {
		return nil, err
	}
	_ = ctrl.SetDeadline(time.Now().Add(3500 * time.Millisecond))
	cleanup := func() { _ = ctrl.Close() }

	if _, err = ctrl.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		cleanup()
		return nil, err
	}
	var greet [2]byte
	if _, err = io.ReadFull(ctrl, greet[:]); err != nil || greet[0] != 0x05 || greet[1] != 0x00 {
		cleanup()
		return nil, errors.New("socks5 handshake rejected or auth required")
	}
	// UDP ASSOCIATE 0.0.0.0:0
	if _, err = ctrl.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		cleanup()
		return nil, err
	}
	var respHdr [4]byte
	if _, err = io.ReadFull(ctrl, respHdr[:]); err != nil || respHdr[0] != 0x05 || respHdr[1] != 0x00 {
		cleanup()
		return nil, errors.New("socks5 udp associate unsupported")
	}
	var relayIP net.IP
	switch respHdr[3] {
	case 0x01:
		var b [4]byte
		if _, err = io.ReadFull(ctrl, b[:]); err != nil {
			cleanup()
			return nil, err
		}
		relayIP = net.IP(b[:])
	case 0x04:
		var b [16]byte
		if _, err = io.ReadFull(ctrl, b[:]); err != nil {
			cleanup()
			return nil, err
		}
		relayIP = net.IP(b[:])
	case 0x03:
		var lBuf [1]byte
		if _, err = io.ReadFull(ctrl, lBuf[:]); err != nil {
			cleanup()
			return nil, err
		}
		dom := make([]byte, int(lBuf[0]))
		if _, err = io.ReadFull(ctrl, dom); err != nil {
			cleanup()
			return nil, err
		}
		ips, lErr := net.LookupIP(string(dom))
		if lErr != nil || len(ips) == 0 {
			cleanup()
			return nil, errors.New("socks5 relay host resolve failed")
		}
		relayIP = ips[0]
	default:
		cleanup()
		return nil, errors.New("socks5 invalid relay atyp")
	}
	var portBuf [2]byte
	if _, err = io.ReadFull(ctrl, portBuf[:]); err != nil {
		cleanup()
		return nil, err
	}
	relayPort := int(binary.BigEndian.Uint16(portBuf[:]))
	if relayPort <= 0 {
		cleanup()
		return nil, errors.New("socks5 relay returned invalid port")
	}
	if relayIP == nil || relayIP.IsUnspecified() {
		if rTcp, ok := ctrl.RemoteAddr().(*net.TCPAddr); ok && rTcp != nil && rTcp.IP != nil {
			relayIP = rTcp.IP
		}
	}
	_ = ctrl.SetDeadline(time.Time{})

	udpNet := "udp4"
	if relayIP != nil && relayIP.To4() == nil {
		udpNet = "udp6"
	}
	localUdp, uErr := net.ListenUDP(udpNet, nil)
	if uErr != nil {
		cleanup()
		return nil, uErr
	}
	_ = localUdp.SetReadBuffer(512 * 1024)
	_ = localUdp.SetWriteBuffer(512 * 1024)
	return &aetherSocks5UdpConn{
		PacketConn: localUdp,
		ctrlConn:   ctrl,
		relayAddr:  &net.UDPAddr{IP: relayIP, Port: relayPort},
	}, nil
}

func recordMasqueWorkingSni(snis ...string) {
	if len(snis) == 0 {
		return
	}
	masqueGlobalGoodSnisMu.Lock()
	defer masqueGlobalGoodSnisMu.Unlock()

	seen := make(map[string]bool, len(masqueGlobalGoodSnis)+len(snis))
	next := make([]string, 0, 32)
	for _, s := range snis {
		clean := strings.TrimSpace(s)
		if clean == "" {
			continue
		}
		key := strings.ToLower(clean)
		if !seen[key] {
			seen[key] = true
			next = append(next, clean)
		}
	}
	for _, existing := range masqueGlobalGoodSnis {
		if len(next) >= 32 {
			break
		}
		key := strings.ToLower(existing)
		if !seen[key] {
			seen[key] = true
			next = append(next, existing)
		}
	}
	masqueGlobalGoodSnis = next
}

func prependWorkingMasqueSnis(candidates []string) []string {
	masqueGlobalGoodSnisMu.Lock()
	goodCopy := append([]string(nil), masqueGlobalGoodSnis...)
	masqueGlobalGoodSnisMu.Unlock()
	if len(goodCopy) == 0 || len(candidates) <= 1 {
		return append([]string(nil), candidates...)
	}

	candSet := make(map[string]string, len(candidates))
	for _, c := range candidates {
		candSet[strings.ToLower(c)] = c
	}

	out := make([]string, 0, len(candidates))
	seen := make(map[string]bool, len(candidates))
	for _, g := range goodCopy {
		key := strings.ToLower(g)
		if orig, ok := candSet[key]; ok && !seen[key] {
			seen[key] = true
			out = append(out, orig)
		}
	}
	for _, c := range candidates {
		key := strings.ToLower(c)
		if !seen[key] {
			seen[key] = true
			out = append(out, c)
		}
	}
	return out
}

type masqueSniRankEntry struct {
	ranked    []string
	expiresAt time.Time
}

type masqueSniProbeResult struct {
	sni    string
	origIx int
	rtt    time.Duration
	ok     bool
}

// rankAetherMasqueSnisByPing concurrently probes candidate SNIs via probeFn
// across up to 240 strided/wave-rotated candidates (when pool > 24) and returns
// reachable SNIs sorted strictly by lowest handshake ping (RTT) first.
func rankAetherMasqueSnisByPing(
	ctx context.Context,
	candidates []string,
	probeFn func(ctx context.Context, sni string) (time.Duration, bool),
) []string {
	if len(candidates) <= 1 || probeFn == nil {
		return append([]string(nil), candidates...)
	}

	var probeIndices []int
	var probeTimeout time.Duration
	var workers int
	var earlyStopMinProbes int32
	var earlyStopMinOk int32

	if len(candidates) <= 32 {
		probeIndices = make([]int, len(candidates))
		for i := range candidates {
			probeIndices[i] = i
		}
		probeTimeout = 1650 * time.Millisecond
		workers = len(candidates)
		earlyStopMinProbes = int32(len(candidates) + 1)
		earlyStopMinOk = int32(len(candidates) + 1)
	} else {
		const maxProbe = 240
		const priorityHead = 40
		selected := make([]bool, len(candidates))
		probeIndices = make([]int, 0, maxProbe)

		headLimit := priorityHead
		if headLimit > len(candidates) {
			headLimit = len(candidates)
		}
		for i := 0; i < headLimit; i++ {
			selected[i] = true
			probeIndices = append(probeIndices, i)
		}

		tailLen := len(candidates) - headLimit
		remainingBudget := maxProbe - len(probeIndices)
		if tailLen > 0 && remainingBudget > 0 {
			if tailLen <= remainingBudget {
				for i := headLimit; i < len(candidates); i++ {
					selected[i] = true
					probeIndices = append(probeIndices, i)
				}
			} else {
				stride := tailLen / remainingBudget
				if stride < 1 {
					stride = 1
				}
				waveOffset := int(masqueProbeWaveSeq.Add(1)-1) % stride
				for pos := headLimit + waveOffset; pos < len(candidates) && len(probeIndices) < maxProbe; pos += stride {
					if !selected[pos] {
						selected[pos] = true
						probeIndices = append(probeIndices, pos)
					}
				}
				for i := headLimit; i < len(candidates) && len(probeIndices) < maxProbe; i++ {
					if !selected[i] {
						selected[i] = true
						probeIndices = append(probeIndices, i)
					}
				}
			}
		}
		probeTimeout = 2600 * time.Millisecond
		workers = 28
		if workers > len(probeIndices) {
			workers = len(probeIndices)
		}
		earlyStopMinProbes = 48
		earlyStopMinOk = 8
	}

	probeCtx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()

	results := make([]masqueSniProbeResult, len(probeIndices))
	for i, origIx := range probeIndices {
		results[i] = masqueSniProbeResult{
			sni:    candidates[origIx],
			origIx: origIx,
		}
	}

	var nextJob atomic.Int32
	var probedCount atomic.Int32
	var okCount atomic.Int32
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer func() { _ = recover() }()
			defer wg.Done()
			for {
				if probeCtx.Err() != nil {
					return
				}
				slot := int(nextJob.Add(1) - 1)
				if slot >= len(probeIndices) {
					return
				}
				sni := results[slot].sni
				rtt, ok := probeFn(probeCtx, sni)
				results[slot].rtt = rtt
				results[slot].ok = ok
				doneN := probedCount.Add(1)
				if ok {
					okN := okCount.Add(1)
					if okN >= earlyStopMinOk && doneN >= earlyStopMinProbes {
						cancel()
						return
					}
				}
			}
		}()
	}
	wg.Wait()

	probedFlags := make([]bool, len(candidates))
	reachable := make([]masqueSniProbeResult, 0, len(probeIndices))
	failed := make([]masqueSniProbeResult, 0, len(probeIndices))
	for _, r := range results {
		probedFlags[r.origIx] = true
		if r.ok {
			if r.rtt <= 0 {
				r.rtt = time.Millisecond
			}
			reachable = append(reachable, r)
		} else {
			failed = append(failed, r)
		}
	}

	sort.SliceStable(reachable, func(i, j int) bool {
		if reachable[i].rtt != reachable[j].rtt {
			return reachable[i].rtt < reachable[j].rtt
		}
		return reachable[i].origIx < reachable[j].origIx
	})
	sort.SliceStable(failed, func(i, j int) bool {
		return failed[i].origIx < failed[j].origIx
	})

	if len(reachable) == 0 {
		return append([]string(nil), candidates...)
	}

	ranked := make([]string, 0, len(candidates))
	goodSnis := make([]string, 0, len(reachable))
	for _, r := range reachable {
		ranked = append(ranked, r.sni)
		goodSnis = append(goodSnis, r.sni)
	}
	if len(candidates) > 10 {
		recordMasqueWorkingSni(goodSnis...)
	}
	for _, f := range failed {
		ranked = append(ranked, f.sni)
	}
	for i, c := range candidates {
		if !probedFlags[i] {
			ranked = append(ranked, c)
		}
	}
	return ranked
}

func (e *Engine) getRankedMasqueSnis(
	ctx context.Context,
	proto string,
	id *mciMasqueIdentity,
	epAddr string,
	candidates []string,
) []string {
	if len(candidates) <= 1 || id == nil {
		return candidates
	}
	normEp := normalizeAetherMaskEndpoint(epAddr)
	prioritized := prependWorkingMasqueSnis(candidates)
	cacheKey := fmt.Sprintf(
		"%s|%s|%d|%s|%s",
		proto,
		normEp,
		len(prioritized),
		strings.ToLower(prioritized[0]),
		strings.ToLower(prioritized[len(prioritized)-1]),
	)
	now := time.Now()

	e.masqueSniRankMu.Lock()
	if e.masqueSniRankCache != nil {
		if ent, ok := e.masqueSniRankCache[cacheKey]; ok && now.Before(ent.expiresAt) && len(ent.ranked) > 0 {
			out := append([]string(nil), ent.ranked...)
			e.masqueSniRankMu.Unlock()
			return out
		}
	}
	e.masqueSniRankMu.Unlock()

	var foundReachable atomic.Bool
	var probeFn func(pCtx context.Context, sni string) (time.Duration, bool)
	if proto == "h3" {
		rAddr, rErr := net.ResolveUDPAddr("udp", normEp)
		if rErr != nil {
			return prioritized
		}
		udpNet := "udp4"
		if rAddr.IP != nil && rAddr.IP.To4() == nil {
			udpNet = "udp6"
		}
		probeFn = func(pCtx context.Context, sni string) (time.Duration, bool) {
			uConn, uErr := net.ListenUDP(udpNet, nil)
			if uErr != nil {
				return 0, false
			}
			qtr := &quic.Transport{Conn: uConn, ConnectionIDLength: 16}
			defer func() {
				_ = qtr.Close()
				_ = uConn.Close()
			}()
			tCfg := &tls.Config{
				Certificates:       []tls.Certificate{id.clientCert},
				ServerName:         sni,
				NextProtos:         []string{"h3"},
				MinVersion:         tls.VersionTLS13,
				InsecureSkipVerify: true,
				VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
					return verifyMasquePeerSpki(rawCerts, id.serverPub)
				},
			}
			qConf := &quic.Config{
				EnableDatagrams: true,
				MaxIdleTimeout:  4 * time.Second,
			}
			t0 := time.Now()
			qc, qErr := qtr.Dial(pCtx, rAddr, tCfg, qConf)
			if qErr != nil {
				return 0, false
			}
			rtt := time.Since(t0)
			_ = qc.CloseWithError(0, "sni-ping")
			foundReachable.Store(true)
			return rtt, true
		}
	} else {
		probeFn = func(pCtx context.Context, sni string) (time.Duration, bool) {
			d := &net.Dialer{Timeout: 1150 * time.Millisecond}
			rawConn, dErr := d.DialContext(pCtx, "tcp", normEp)
			if dErr != nil {
				return 0, false
			}
			tCfg := &tls.Config{
				Certificates:       []tls.Certificate{id.clientCert},
				ServerName:         sni,
				NextProtos:         []string{"h2", "http/1.1"},
				MinVersion:         tls.VersionTLS12,
				InsecureSkipVerify: true,
				VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
					return verifyMasquePeerSpki(rawCerts, id.serverPub)
				},
			}
			t0 := time.Now()
			tConn := tls.Client(rawConn, tCfg)
			hErr := tConn.HandshakeContext(pCtx)
			_ = rawConn.Close()
			if hErr != nil {
				return 0, false
			}
			foundReachable.Store(true)
			return time.Since(t0), true
		}
	}

	ranked := rankAetherMasqueSnisByPing(ctx, prioritized, probeFn)
	ttl := masqueSniRankFailTTL
	if foundReachable.Load() {
		ttl = masqueSniRankTTL
	}
	e.masqueSniRankMu.Lock()
	if e.masqueSniRankCache == nil {
		e.masqueSniRankCache = make(map[string]masqueSniRankEntry)
	}
	e.masqueSniRankCache[cacheKey] = masqueSniRankEntry{
		ranked:    append([]string(nil), ranked...),
		expiresAt: time.Now().Add(ttl),
	}
	e.masqueSniRankMu.Unlock()
	return ranked
}

func resolveAetherPlan(regime, aetherProto, aetherTransport string) aetherExecutionPlan {
	r := strings.ToLower(strings.TrimSpace(regime))
	if r == "" {
		r = "auto"
	} else if r == "standard" {
		r = "normal"
	} else if r == "mci" {
		r = "masque"
	}

	p := strings.ToLower(strings.TrimSpace(aetherProto))
	if p == "" {
		p = "auto"
	}
	tr := strings.ToLower(strings.TrimSpace(aetherTransport))
	if tr == "" {
		tr = "auto"
	}

	plan := aetherExecutionPlan{
		Regime:    r,
		Proto:     p,
		Transport: tr,
	}

	switch tr {
	case "h2":
		plan.PreferH2 = true
	case "h3":
		plan.PreferH3 = true
	default:
		plan.PreferH2 = true
		plan.PreferH3 = true
	}

	switch p {
	case "masque":
		plan.AllowMasque = true
		plan.PreferMasque = true
	case "wireguard":
		plan.AllowWireGuard = true
		plan.SendQuicDecoys = r == "severe" || r == "blackout" || r == "extreme" || tr == "h3"
	case "warp-in-masque":
		plan.AllowMasque = true
		plan.PreferMasque = true
		plan.UseGoolWGOverM = true
	case "warp-in-warp":
		plan.AllowWireGuard = true
		plan.UseGoolWGOverW = true
		plan.SendQuicDecoys = tr == "h3" || tr == "auto" || r == "severe" || r == "blackout" || r == "extreme"
	case "masque-in-masque":
		plan.AllowMasque = true
		plan.PreferMasque = true
		plan.UseMasqueInM = true
	default:
		plan.Proto = "auto"
		switch tr {
		case "h2":
			plan.AllowMasque = true
			plan.PreferMasque = true
		case "h3":
			plan.AllowMasque = true
			plan.AllowWireGuard = true
			plan.PreferMasque = true
			plan.SendQuicDecoys = true
		default:
			plan.AllowMasque = true
			plan.AllowWireGuard = true
			plan.PreferMasque = r != "normal"
			plan.SendQuicDecoys = r != "normal"
		}
	}

	return plan
}

func newCleanCloudflareHTTPClient(fragSize int, sniHosts ...string) *http.Client {
	return newCleanCloudflareHTTPClientWithDialer(fragSize, nil, sniHosts...)
}

func newCleanCloudflareHTTPClientWithDialer(
	fragSize int,
	dialFn func(ctx context.Context, network, addr string) (net.Conn, error),
	sniHosts ...string,
) *http.Client {
	sniHost := "api.cloudflareclient.com"
	if len(sniHosts) > 0 && strings.TrimSpace(sniHosts[0]) != "" {
		sniHost = strings.TrimSpace(sniHosts[0])
	}
	dialer := &net.Dialer{Timeout: 4 * time.Second}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			var rawConn net.Conn
			var err error
			if dialFn != nil {
				dCtx := ctx
				var dCancel context.CancelFunc
				if _, hasDl := ctx.Deadline(); !hasDl {
					dCtx, dCancel = context.WithTimeout(ctx, 8*time.Second)
				}
				rawConn, err = dialFn(dCtx, network, addr)
				if dCancel != nil {
					dCancel()
				}
			} else {
				rawConn, err = dialer.DialContext(ctx, network, addr)
			}
			if err != nil {
				return nil, err
			}
			if fragSize > 0 && dialFn == nil {
				return &fragmentingConn{Conn: rawConn, fragSize: fragSize}, nil
			}
			return rawConn, nil
		},
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: sniHost,
		},
		IdleConnTimeout: 15 * time.Second,
	}
	clientTimeout := 6 * time.Second
	if dialFn != nil {
		clientTimeout = 10 * time.Second
	}
	return &http.Client{Transport: tr, Timeout: clientTimeout}
}

// RegisterWarpAccountJSON enrolls a free Cloudflare WARP WireGuard keypair using concurrent direct + fragmented TLS racing.
func RegisterWarpAccountJSON() string {
	acct := registerWarpAccount()
	raw, err := json.Marshal(acct)
	if err != nil {
		return `{"registration_ok":false,"status_note":"marshal error"}`
	}
	return string(raw)
}

func registerWarpAccount() WarpAccountInfo {
	return registerWarpAccountWithDialer(nil)
}

func registerWarpAccountWithDialer(dialFn func(ctx context.Context, network, addr string) (net.Conn, error)) WarpAccountInfo {
	privB64, pubB64, err := GenerateX25519KeyPair()
	if err != nil {
		return WarpAccountInfo{
			PeerPublicKey:  defaultWarpPeerPubKey,
			IPv4:           "172.16.0.2/32",
			IPv6:           "2606:4700:110::2/128",
			Reserved:       []int{0, 0, 0},
			RegistrationOk: false,
			StatusNote:     "خطا در تولید کلید Curve25519",
		}
	}

	reqBody, _ := json.Marshal(map[string]string{
		"key":           pubB64,
		"install_id":    "",
		"fcm_token":     "",
		"tos":           time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		"model":         "Android",
		"serial_number": "",
		"locale":        "fa_IR",
	})

	attempts := []struct {
		url      string
		hostHdr  string
		fragSize int
	}{
		{"https://104.24.4.6/v0a4471/reg", "api.devices.cloudflare.com", 0},
		{"https://162.159.199.186/v0a4471/reg", "api.cloudflareclient.com", 5},
		{"https://162.159.198.111/v0a2158/reg", "api.cloudflareclient.com", 5},
		{"https://162.159.199.161/v0a2158/reg", "api.cloudflareclient.com", 5},
		{"https://188.114.97.3/v0a2158/reg", "api.cloudflareclient.com", 5},
		{"https://162.159.192.1/v0a2158/reg", "api.cloudflareclient.com", 5},
		{"https://162.159.135.42/v0a2158/reg", "api.cloudflareclient.com", 5},
		{"https://104.28.214.161/v0a2158/reg", "api.cloudflareclient.com", 5},
		{"https://api.cloudflareclient.com/v0a4471/reg", "api.cloudflareclient.com", 0},
	}

	raceWait := 6500 * time.Millisecond
	if dialFn != nil {
		raceWait = 8500 * time.Millisecond
	}
	raceCtx, raceCancel := context.WithTimeout(context.Background(), raceWait)
	defer raceCancel()
	winCh := make(chan WarpAccountInfo, len(attempts))
	var wg sync.WaitGroup

	for _, att := range attempts {
		wg.Add(1)
		go func(targetURL, hostHdr string, frag int) {
			defer func() { _ = recover() }()
			defer wg.Done()

			client := newCleanCloudflareHTTPClientWithDialer(frag, dialFn, hostHdr)
			req, reqErr := http.NewRequestWithContext(raceCtx, "POST", targetURL, bytes.NewReader(reqBody))
			if reqErr != nil {
				return
			}
			req.Host = hostHdr
			req.Header.Set("Content-Type", "application/json; charset=UTF-8")
			if strings.Contains(targetURL, "v0a4471") {
				req.Header.Set("User-Agent", "WARP for Android")
				req.Header.Set("CF-Client-Version", "a-6.35-4471")
			} else {
				req.Header.Set("User-Agent", "okhttp/3.12.1")
			}

			resp, doErr := client.Do(req)
			if doErr != nil {
				return
			}
			body, readErr := io.ReadAll(io.LimitReader(resp.Body, 32768))
			_ = resp.Body.Close()
			if resp.StatusCode < 200 || resp.StatusCode >= 300 || readErr != nil {
				return
			}

			var parsed struct {
				ID     string `json:"id"`
				Config struct {
					ClientID  string `json:"client_id"`
					Interface struct {
						Addresses struct {
							V4 string `json:"v4"`
							V6 string `json:"v6"`
						} `json:"addresses"`
					} `json:"interface"`
					Peers []struct {
						PublicKey string `json:"public_key"`
					} `json:"peers"`
				} `json:"config"`
			}
			if jsonErr := json.Unmarshal(body, &parsed); jsonErr != nil {
				return
			}

			reserved := []int{0, 0, 0}
			if parsed.Config.ClientID != "" {
				if dec, decErr := base64.StdEncoding.DecodeString(parsed.Config.ClientID); decErr == nil && len(dec) >= 3 {
					reserved = []int{int(dec[0]), int(dec[1]), int(dec[2])}
				}
			}

			peerKey := defaultWarpPeerPubKey
			if len(parsed.Config.Peers) > 0 && parsed.Config.Peers[0].PublicKey != "" {
				peerKey = parsed.Config.Peers[0].PublicKey
			}
			v4 := parsed.Config.Interface.Addresses.V4
			if v4 == "" {
				v4 = "172.16.0.2"
			}
			if !strings.Contains(v4, "/") {
				v4 += "/32"
			}
			v6 := parsed.Config.Interface.Addresses.V6
			if v6 == "" {
				v6 = "2606:4700:110::2"
			}
			if !strings.Contains(v6, "/") {
				v6 += "/128"
			}

			select {
			case winCh <- WarpAccountInfo{
				DeviceID:       parsed.ID,
				PrivateKey:     privB64,
				PublicKey:      pubB64,
				PeerPublicKey:  peerKey,
				IPv4:           v4,
				IPv6:           v6,
				Reserved:       reserved,
				RegistrationOk: true,
				StatusNote:     "ثبت‌نام زنده Aether با کلید X25519 و Client-ID کلودفلر انجام شد.",
			}:
			default:
			}
		}(att.url, att.hostHdr, att.fragSize)
	}

	go func() {
		defer func() { _ = recover() }()
		wg.Wait()
		close(winCh)
	}()

	select {
	case win, ok := <-winCh:
		raceCancel()
		if ok && win.RegistrationOk {
			return win
		}
	case <-raceCtx.Done():
	}

	return WarpAccountInfo{
		DeviceID:       fmt.Sprintf("local-%d", time.Now().Unix()),
		PrivateKey:     privB64,
		PublicKey:      pubB64,
		PeerPublicKey:  defaultWarpPeerPubKey,
		IPv4:           "172.16.0.2/32",
		IPv6:           "2606:4700:110::2/128",
		Reserved:       []int{0, 0, 0},
		RegistrationOk: false,
		StatusNote:     "ارتباط با API ثبت‌نام کلودفلر برقرار نشد.",
	}
}

// warpChaosBind wraps wireguard-go conn.Bind to inject optional UDP junk packets
// asynchronously before handshakes and populate Cloudflare WARP's 3-byte client_id reserved field.
type warpChaosBind struct {
	mu         sync.RWMutex
	inner      conn.Bind
	reserved   [3]byte
	junkCount  int
	junkActive atomic.Bool
	closed     atomic.Bool
}

func (b *warpChaosBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.RLock()
	inner := b.inner
	closed := b.closed.Load()
	b.mu.RUnlock()
	if closed || inner == nil {
		return nil, 0, errors.New("warp bind closed")
	}
	fns, actualPort, err := inner.Open(port)
	if err != nil {
		return nil, 0, err
	}
	wrapped := make([]conn.ReceiveFunc, len(fns))
	for i, fn := range fns {
		origFn := fn
		wrapped[i] = func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
			n, rErr := origFn(packets, sizes, eps)
			for j := 0; j < n; j++ {
				if sizes[j] >= 4 && packets[j][0] >= 1 && packets[j][0] <= 4 {
					packets[j][1] = 0
					packets[j][2] = 0
					packets[j][3] = 0
				}
			}
			return n, rErr
		}
	}
	return wrapped, actualPort, nil
}

func (b *warpChaosBind) Close() error {
	b.closed.Store(true)
	b.mu.Lock()
	inner := b.inner
	b.inner = nil
	b.mu.Unlock()
	if inner == nil {
		return nil
	}
	return inner.Close()
}

func (b *warpChaosBind) SetMark(mark uint32) error {
	b.mu.RLock()
	inner := b.inner
	closed := b.closed.Load()
	b.mu.RUnlock()
	if closed || inner == nil {
		return nil
	}
	return inner.SetMark(mark)
}

func (b *warpChaosBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	b.mu.RLock()
	inner := b.inner
	closed := b.closed.Load()
	b.mu.RUnlock()
	if closed || inner == nil {
		return nil, errors.New("warp bind closed")
	}
	return inner.ParseEndpoint(s)
}

func (b *warpChaosBind) BatchSize() int {
	b.mu.RLock()
	inner := b.inner
	closed := b.closed.Load()
	b.mu.RUnlock()
	if closed || inner == nil {
		return 1
	}
	return inner.BatchSize()
}

func (b *warpChaosBind) emitJunkAsync(ep conn.Endpoint) {
	b.mu.RLock()
	inner := b.inner
	closed := b.closed.Load()
	b.mu.RUnlock()
	if closed || inner == nil || ep == nil || b.junkCount <= 0 {
		return
	}
	if !b.junkActive.CompareAndSwap(false, true) {
		return
	}
	count := b.junkCount
	go func() {
		defer func() { _ = recover() }()
		defer b.junkActive.Store(false)
		for k := 0; k < count; k++ {
			if b.closed.Load() {
				return
			}
			var szBuf [1]byte
			_, _ = rand.Read(szBuf[:])
			sz := 44 + int(szBuf[0]%76)
			junk := make([]byte, sz)
			_, _ = rand.Read(junk)
			junk[0] = 0x42 + (junk[0] % 0x3b)
			_ = inner.Send([][]byte{junk}, ep)
			time.Sleep(800 * time.Microsecond)
		}
	}()
}

func (b *warpChaosBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	b.mu.RLock()
	inner := b.inner
	closed := b.closed.Load()
	b.mu.RUnlock()
	if closed || inner == nil || ep == nil || len(bufs) == 0 {
		return nil
	}

	isHandshakeInit := false
	for _, p := range bufs {
		if len(p) >= 4 && p[0] == 1 {
			isHandshakeInit = true
			break
		}
	}

	if isHandshakeInit && b.junkCount > 0 {
		b.emitJunkAsync(ep)
	}

	hasReserved := (b.reserved[0] | b.reserved[1] | b.reserved[2]) != 0
	if !hasReserved {
		return inner.Send(bufs, ep)
	}

	outBufs := make([][]byte, len(bufs))
	for i, p := range bufs {
		if len(p) >= 4 {
			cp := append([]byte(nil), p...)
			cp[1] = b.reserved[0]
			cp[2] = b.reserved[1]
			cp[3] = b.reserved[2]
			outBufs[i] = cp
		} else {
			outBufs[i] = p
		}
	}
	return inner.Send(outBufs, ep)
}

// netstackUDPEndpoint implements conn.Endpoint for Gool nested WireGuard over an outer *netstack.Net.
type netstackUDPEndpoint struct {
	ap netip.AddrPort
}

func (e *netstackUDPEndpoint) ClearSrc()           {}
func (e *netstackUDPEndpoint) SrcToString() string { return "" }
func (e *netstackUDPEndpoint) DstToString() string { return e.ap.String() }
func (e *netstackUDPEndpoint) DstToBytes() []byte {
	b, _ := e.ap.MarshalBinary()
	return b
}
func (e *netstackUDPEndpoint) DstIP() netip.Addr { return e.ap.Addr() }
func (e *netstackUDPEndpoint) SrcIP() netip.Addr { return netip.Addr{} }

// netstackUDPConnBind implements wireguard-go's conn.Bind interface on top of an outer
// gVisor *netstack.Net so inner WireGuard packets tunnel cleanly through outer MASQUE or outer WireGuard (Gool).
type netstackUDPConnBind struct {
	outerNet  *netstack.Net
	reserved  [3]byte
	mu        sync.Mutex
	pc        net.Conn
	recvCh    chan []byte
	closeCh   chan struct{}
	closed    atomic.Bool
	closeOnce sync.Once
}

func newNetstackUDPConnBind(outerNet *netstack.Net, reserved [3]byte) *netstackUDPConnBind {
	return &netstackUDPConnBind{
		outerNet: outerNet,
		reserved: reserved,
		recvCh:   make(chan []byte, 128),
		closeCh:  make(chan struct{}),
	}
}

func (b *netstackUDPConnBind) Open(_ uint16) ([]conn.ReceiveFunc, uint16, error) {
	if b.closed.Load() || b.outerNet == nil {
		return nil, 0, errors.New("netstack bind closed or nil outer netstack")
	}
	recvFn := func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		select {
		case <-b.closeCh:
			return 0, net.ErrClosed
		case pkt, ok := <-b.recvCh:
			if !ok {
				return 0, net.ErrClosed
			}
			if len(packets) == 0 || len(sizes) == 0 {
				return 0, nil
			}
			n := copy(packets[0], pkt)
			if n >= 4 && packets[0][0] >= 1 && packets[0][0] <= 4 {
				packets[0][1] = 0
				packets[0][2] = 0
				packets[0][3] = 0
			}
			sizes[0] = n
			if len(eps) > 0 {
				b.mu.Lock()
				curConn := b.pc
				b.mu.Unlock()
				if curConn != nil && curConn.RemoteAddr() != nil {
					if ap, err := netip.ParseAddrPort(curConn.RemoteAddr().String()); err == nil {
						eps[0] = &netstackUDPEndpoint{ap: ap}
					}
				}
			}
			return 1, nil
		}
	}
	return []conn.ReceiveFunc{recvFn}, 0, nil
}

func (b *netstackUDPConnBind) Close() error {
	b.closed.Store(true)
	b.closeOnce.Do(func() {
		close(b.closeCh)
		b.mu.Lock()
		pc := b.pc
		b.pc = nil
		b.mu.Unlock()
		if pc != nil {
			_ = pc.Close()
		}
	})
	return nil
}

func (b *netstackUDPConnBind) SetMark(_ uint32) error { return nil }

func (b *netstackUDPConnBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(strings.TrimSpace(s))
	if err != nil {
		return nil, err
	}
	return &netstackUDPEndpoint{ap: ap}, nil
}

func (b *netstackUDPConnBind) BatchSize() int { return 1 }

func (b *netstackUDPConnBind) ensureConn(target string) (net.Conn, error) {
	b.mu.Lock()
	if b.closed.Load() {
		b.mu.Unlock()
		return nil, net.ErrClosed
	}
	if b.pc != nil {
		pc := b.pc
		b.mu.Unlock()
		return pc, nil
	}
	b.mu.Unlock()

	dCtx, dCancel := context.WithTimeout(context.Background(), 4*time.Second)
	pc, err := b.outerNet.DialContext(dCtx, "udp", target)
	dCancel()
	if err != nil {
		return nil, err
	}

	b.mu.Lock()
	if b.closed.Load() {
		b.mu.Unlock()
		_ = pc.Close()
		return nil, net.ErrClosed
	}
	if b.pc != nil {
		existing := b.pc
		b.mu.Unlock()
		_ = pc.Close()
		return existing, nil
	}
	b.pc = pc
	b.mu.Unlock()

	go func(c net.Conn) {
		defer func() { _ = recover() }()
		buf := make([]byte, 4096)
		for {
			n, rErr := c.Read(buf)
			if n > 0 {
				cp := append([]byte(nil), buf[:n]...)
				select {
				case b.recvCh <- cp:
				case <-b.closeCh:
					return
				}
			}
			if rErr != nil {
				return
			}
		}
	}(pc)

	return pc, nil
}

func (b *netstackUDPConnBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	if b.closed.Load() || ep == nil || len(bufs) == 0 {
		return nil
	}
	pc, err := b.ensureConn(ep.DstToString())
	if err != nil {
		return err
	}
	hasReserved := (b.reserved[0] | b.reserved[1] | b.reserved[2]) != 0
	for _, p := range bufs {
		if len(p) == 0 {
			continue
		}
		out := p
		if hasReserved && len(p) >= 4 && p[0] >= 1 && p[0] <= 4 {
			cp := append([]byte(nil), p...)
			cp[1] = b.reserved[0]
			cp[2] = b.reserved[1]
			cp[3] = b.reserved[2]
			out = cp
		}
		if _, wErr := pc.Write(out); wErr != nil {
			b.mu.Lock()
			if b.pc == pc {
				b.pc = nil
			}
			b.mu.Unlock()
			_ = pc.Close()
			return wErr
		}
	}
	return nil
}

type warpProbeWin struct {
	ep  string
	dev *device.Device
	net *netstack.Net
}

func (e *Engine) probeWarpEndpoint(
	ctx context.Context,
	ep string,
	privHex string,
	peerHex string,
	localAddr netip.Addr,
	reservedBytes [3]byte,
	junkCount int,
) (*warpProbeWin, error) {
	isMciOrHeavy := e.profile.Regime == "masque" || e.profile.Regime == "mci" || e.profile.Regime == "extreme" || e.profile.Regime == "severe" || e.profile.Regime == "blackout"
	mtu := 1280
	keepalive := 35
	if isMciOrHeavy {
		mtu = 1200
		keepalive = 15
	}
	if (e.profile.Regime == "masque" || e.profile.Regime == "mci" || e.profile.Regime == "extreme") && junkCount < 5 {
		junkCount = 5
	} else if e.profile.Regime == "blackout" && junkCount < 4 {
		junkCount = 4
	}

	tunDev, tnet, err := netstack.CreateNetTUN(
		[]netip.Addr{localAddr},
		[]netip.Addr{netip.MustParseAddr("1.1.1.1")},
		mtu,
	)
	if err != nil {
		return nil, err
	}

	bind := &warpChaosBind{
		inner:     newMciMultiBind([3]byte{}, isMciOrHeavy || junkCount > 0),
		reserved:  reservedBytes,
		junkCount: junkCount,
	}
	dev := device.NewDevice(tunDev, bind, device.NewLogger(device.LogLevelSilent, ""))

	ipc := fmt.Sprintf(
		"private_key=%s\npublic_key=%s\nendpoint=%s\nallowed_ip=0.0.0.0/0\nallowed_ip=::/0\npersistent_keepalive_interval=%d\n",
		privHex,
		peerHex,
		ep,
		keepalive,
	)
	if err := dev.IpcSet(ipc); err != nil {
		dev.Close()
		return nil, err
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, err
	}

	probeDone := make(chan error, 1)
	go func() {
		defer func() { _ = recover() }()
		probeDone <- probeNetstackTLS(ctx, tnet)
	}()

	select {
	case err := <-probeDone:
		if err == nil {
			return &warpProbeWin{ep: ep, dev: dev, net: tnet}, nil
		}
		dev.Close()
		return nil, err
	case <-ctx.Done():
		dev.Close()
		return nil, ctx.Err()
	}
}

func probeNetstackTLS(ctx context.Context, tnet *netstack.Net) error {
	if tnet == nil {
		return errors.New("nil netstack")
	}
	targets := []string{"1.1.1.1:443", "1.0.0.1:443"}
	var lastErr error
	for _, tgt := range targets {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		c, dErr := tnet.DialContext(ctx, "tcp", tgt)
		if dErr != nil {
			lastErr = dErr
			continue
		}
		tConn := tls.Client(c, &tls.Config{
			ServerName: "cloudflare-dns.com",
			MinVersion: tls.VersionTLS12,
			RootCAs:    getRamerVerifiedRootCAs(),
		})
		hErr := tConn.HandshakeContext(ctx)
		_ = tConn.Close()
		if hErr == nil {
			return nil
		}
		lastErr = hErr
	}
	return lastErr
}

func selectOptimalWarpRegime(masqueH2Ok bool, masqueRttMs int64, wgUdpOk bool, wgUdpRttMs int64) string {
	if !wgUdpOk {
		if !masqueH2Ok || masqueRttMs > 500 {
			return "extreme"
		}
		if masqueRttMs > 260 {
			return "severe"
		}
		return "masque"
	}
	if masqueH2Ok && (wgUdpRttMs > 240 || (wgUdpRttMs-masqueRttMs) > 65) {
		return "masque"
	}
	if wgUdpRttMs <= 140 {
		return "normal"
	}
	return "masque"
}

func (e *Engine) getWgNet() *netstack.Net {
	e.warpMu.Lock()
	defer e.warpMu.Unlock()
	return e.wgNet
}

type aetherStrictCustomSpec struct {
	Enabled   bool
	IP        string
	Port      int
	CustomSni string
}

func parseStrictAetherCustomSpec(prof ClientProfile) aetherStrictCustomSpec {
	spec := aetherStrictCustomSpec{
		Enabled:   prof.AetherCustomEnabled,
		CustomSni: strings.TrimSpace(prof.MasqueSni),
	}
	if !spec.Enabled {
		return spec
	}
	rawEp := strings.TrimSpace(strings.Split(prof.Endpoint, "->")[0])
	if rawEp == "" {
		// Helper Aether callers (Tor / Psiphon) may carry the custom endpoint in SavedWarpEndpoint.
		rawEp = strings.TrimSpace(strings.Split(prof.SavedWarpEndpoint, "->")[0])
	}
	if rawEp == "" {
		return spec
	}
	if strings.HasPrefix(rawEp, ":") {
		if p, err := strconv.Atoi(strings.TrimPrefix(rawEp, ":")); err == nil && p >= 1 && p <= 65535 {
			spec.Port = p
		}
		return spec
	}
	if h, pStr, err := net.SplitHostPort(rawEp); err == nil {
		spec.IP = strings.Trim(strings.TrimSpace(h), "[]")
		if p, pErr := strconv.Atoi(strings.TrimSpace(pStr)); pErr == nil && p >= 1 && p <= 65535 {
			spec.Port = p
		}
		return spec
	}
	spec.IP = strings.Trim(rawEp, "[]")
	return spec
}

func rewriteEndpointsWithPort(endpoints []string, port int) []string {
	if port < 1 || port > 65535 {
		return endpoints
	}
	portStr := strconv.Itoa(port)
	seen := make(map[string]bool, len(endpoints))
	out := make([]string, 0, len(endpoints))
	for _, ep := range endpoints {
		h, _, err := net.SplitHostPort(strings.TrimSpace(ep))
		if err != nil || strings.TrimSpace(h) == "" {
			continue
		}
		nep := net.JoinHostPort(strings.Trim(strings.TrimSpace(h), "[]"), portStr)
		if !seen[nep] {
			seen[nep] = true
			out = append(out, nep)
		}
	}
	return out
}

func isMasquePortNumber(port int) bool {
	return port == 443 || port == 8443 || port == 4443 || port == 8095
}

func (e *Engine) buildAetherUdpCandidates(savedEp string) []string {
	spec := parseStrictAetherCustomSpec(e.profile)
	if spec.Enabled && spec.IP != "" {
		if spec.Port > 0 {
			return []string{net.JoinHostPort(spec.IP, strconv.Itoa(spec.Port))}
		}
		ports := []string{"2408", "500", "1701", "4500", "880", "894"}
		strictOut := make([]string, 0, len(ports))
		for _, p := range ports {
			strictOut = append(strictOut, net.JoinHostPort(spec.IP, p))
		}
		return strictOut
	}

	seen := make(map[string]bool, len(defaultWarpFallbackEndpoints)+len(mciWarpExtraEndpoints)+8)
	out := make([]string, 0, len(defaultWarpFallbackEndpoints)+len(mciWarpExtraEndpoints)+8)
	addCand := func(raw string) {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.Contains(trimmed, "->") {
			return
		}
		if _, p, err := net.SplitHostPort(trimmed); err == nil {
			if p == "443" || p == "8443" || p == "4443" || p == "8095" {
				return
			}
		}
		nep := normalizeAetherUdpEndpoint(trimmed)
		if nep != "" && !seen[nep] {
			seen[nep] = true
			out = append(out, nep)
		}
	}

	// Explicit user/saved UDP endpoint takes strict priority only when configured.
	addCand(e.profile.Endpoint)
	addCand(savedEp)
	for _, fb := range e.profile.WarpFallbacks {
		addCand(fb)
	}
	for _, def := range defaultWarpFallbackEndpoints {
		addCand(def)
	}
	for _, ex := range mciWarpExtraEndpoints {
		addCand(ex)
	}
	if e.profile.WarpDeepScan {
		for _, ep := range warpDeepScanExtraEndpoints {
			addCand(ep)
		}
	}
	if spec.Enabled && spec.Port > 0 {
		return rewriteEndpointsWithPort(out, spec.Port)
	}
	return out
}

func (e *Engine) dialGoolWgOverNetstack(
	ctx context.Context,
	outerClose func(),
	outerNet *netstack.Net,
	outerLabel string,
	innerEp string,
	privHex string,
	peerHex string,
	localAddr netip.Addr,
	reservedBytes [3]byte,
	legKind string,
) (*mciSwarmLeg, error) {
	return e.dialGoolWgOverNetstackWithNat64(ctx, outerClose, outerNet, outerLabel, innerEp, privHex, peerHex, localAddr, reservedBytes, legKind, true)
}

func (e *Engine) dialGoolWgOverNetstackWithNat64(
	ctx context.Context,
	outerClose func(),
	outerNet *netstack.Net,
	outerLabel string,
	innerEp string,
	privHex string,
	peerHex string,
	localAddr netip.Addr,
	reservedBytes [3]byte,
	legKind string,
	allowNat64 bool,
) (*mciSwarmLeg, error) {
	if outerNet == nil {
		return nil, errors.New("nil outer netstack for gool")
	}
	udpEp := normalizeAetherUdpEndpoint(innerEp)
	if udpEp == "" {
		udpEp = "162.159.192.1:2408"
	}
	dialEp := udpEp
	nat64Label := ""
	if allowNat64 {
		if nat64Ep, cc, ok := synthesizeNat64Endpoint(udpEp, e.profile.AetherNat64Country); ok {
			dialEp = nat64Ep
			nat64Label = " [NAT64 " + cc + "]"
		}
	}
	tunDev, innerNet, err := netstack.CreateNetTUN(
		[]netip.Addr{localAddr},
		[]netip.Addr{netip.MustParseAddr("1.1.1.1")},
		aetherInnerGoolWgMTU,
	)
	if err != nil {
		return nil, err
	}

	bind := newNetstackUDPConnBind(outerNet, reservedBytes)
	dev := device.NewDevice(tunDev, bind, device.NewLogger(device.LogLevelSilent, ""))
	ipc := fmt.Sprintf(
		"private_key=%s\npublic_key=%s\nendpoint=%s\nallowed_ip=0.0.0.0/0\nallowed_ip=::/0\npersistent_keepalive_interval=15\n",
		privHex,
		peerHex,
		dialEp,
	)
	if err := dev.IpcSet(ipc); err != nil {
		dev.Close()
		return nil, err
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, err
	}

	if !e.isAetherFastConnect() {
		probeDone := make(chan error, 1)
		go func() {
			defer func() { _ = recover() }()
			probeDone <- probeMciHTTPData(ctx, innerNet)
		}()

		select {
		case pErr := <-probeDone:
			if pErr != nil {
				dev.Close()
				if allowNat64 && dialEp != udpEp {
					// Graceful fallback to direct IPv4 inner endpoint without mutating shared e.profile
					return e.dialGoolWgOverNetstackWithNat64(ctx, outerClose, outerNet, outerLabel, udpEp, privHex, peerHex, localAddr, reservedBytes, legKind, false)
				}
				return nil, pErr
			}
		case <-ctx.Done():
			dev.Close()
			return nil, ctx.Err()
		}
	}

	leg := &mciSwarmLeg{
		id:        fmt.Sprintf("gool-%s-%d", legKind, time.Now().UnixNano()),
		kind:      legKind,
		ep:        outerLabel + " -> " + udpEp + nat64Label,
		dev:       dev,
		net:       innerNet,
		createdAt: time.Now(),
		masqueClose: func() {
			if outerClose != nil {
				outerClose()
			}
		},
	}
	leg.lastSpeedBps.Store(128 * 1024)
	leg.touchHealthy()
	return leg, nil
}

// startWarpSession is the unified Aether entry point supporting all 6 aether_proto modes
// and all 3 aether_transport modes with concurrent diversified Cloudflare subnet racing.
func (e *Engine) startWarpSession() {
	defer func() { _ = recover() }()
	deadline := time.Now().Add(time.Duration(e.timeoutSec) * time.Second)
	privB64 := strings.TrimSpace(e.profile.WarpPrivateKey)
	peerPubB64 := strings.TrimSpace(e.profile.WarpPeerPublicKey)
	if peerPubB64 == "" {
		peerPubB64 = defaultWarpPeerPubKey
	}
	reservedBytes := [3]byte{}
	if len(e.profile.WarpReserved) >= 3 {
		reservedBytes = [3]byte{
			byte(e.profile.WarpReserved[0] & 0xff),
			byte(e.profile.WarpReserved[1] & 0xff),
			byte(e.profile.WarpReserved[2] & 0xff),
		}
	}
	localIPStr := strings.TrimSpace(strings.Split(e.profile.WarpLocalIP, "/")[0])
	if localIPStr == "" {
		localIPStr = "172.16.0.2"
	}

	needReg := privB64 == "" || (!e.profile.WarpRegOk && (reservedBytes[0]|reservedBytes[1]|reservedBytes[2]) == 0)
	if needReg {
		e.activeTransport.Store("در حال دریافت کلید Aether از کلودفلر...")
		acct := registerWarpAccount()
		if !acct.RegistrationOk && privB64 == "" {
			e.markFailed("ثبت‌نام Aether با کلودفلر برقرار نشد؛ اتصال اینترنت را بررسی کنید.", "خطای ثبت‌نام Aether")
			return
		}
		if acct.PrivateKey != "" {
			privB64 = acct.PrivateKey
		}
		if acct.PeerPublicKey != "" {
			peerPubB64 = acct.PeerPublicKey
		}
		if len(acct.Reserved) >= 3 {
			reservedBytes = [3]byte{
				byte(acct.Reserved[0] & 0xff),
				byte(acct.Reserved[1] & 0xff),
				byte(acct.Reserved[2] & 0xff),
			}
		}
		if acct.IPv4 != "" {
			localIPStr = strings.Split(acct.IPv4, "/")[0]
		}
	}

	privRaw, err1 := base64.StdEncoding.DecodeString(privB64)
	peerRaw, err2 := base64.StdEncoding.DecodeString(peerPubB64)
	localAddr, err3 := netip.ParseAddr(localIPStr)
	if err1 != nil || len(privRaw) != 32 || err2 != nil || len(peerRaw) != 32 || err3 != nil {
		e.markFailed("کلید Aether نامعتبر است؛ یک‌بار کلید جدید بسازید.", "کلید Aether نامعتبر")
		return
	}

	privHex := hex.EncodeToString(privRaw)
	peerHex := hex.EncodeToString(peerRaw)
	savedEp := strings.TrimSpace(e.profile.SavedWarpEndpoint)
	candidates := e.buildAetherUdpCandidates(savedEp)

	plan := resolveAetherPlan(e.profile.Regime, e.profile.AetherProto, e.profile.AetherTransport)
	baseJunk := e.profile.WarpJunkCount
	if baseJunk == 0 {
		if plan.SendQuicDecoys {
			baseJunk = 5
		} else {
			baseJunk = 2
		}
	}

	// Single unified Aether engine (strictly zero Psiphon dependency).
	e.startMciWarpSession(deadline, privHex, peerHex, localAddr, reservedBytes, baseJunk, savedEp, candidates)
}

func (e *Engine) monitorWarpHealth(
	privHex string,
	peerHex string,
	localAddr netip.Addr,
	reservedBytes [3]byte,
	baseJunk int,
	candidates []string,
) {
	defer func() { _ = recover() }()
	fails := 0
	recoveryMisses := 0
	lastDown := e.bytesDown.Load()
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()

	for e.running.Load() {
		select {
		case <-e.stopCh:
			return
		case <-ticker.C:
		}
		if !e.running.Load() {
			return
		}

		curDown := e.bytesDown.Load()
		lastFlow := e.lastFlowNano.Load()
		if curDown-lastDown >= 16384 || (lastFlow > 0 && time.Now().UnixNano()-lastFlow < int64(8*time.Second)) {
			lastDown = curDown
			fails = 0
			recoveryMisses = 0
			continue
		}
		lastDown = curDown

		curNet := e.getWgNet()
		ctx, cancel := e.contextWithStopTimeout(4500 * time.Millisecond)
		err := probeNetstackTLS(ctx, curNet)
		cancel()
		if err == nil {
			fails = 0
			recoveryMisses = 0
			continue
		}

		fails++
		if fails < 2 {
			continue
		}

		e.activeTransport.Store("بازیابی مسیر Aether (تست اندپوینت جدید کلودفلر)...")
		recovered := false
		for _, ep := range candidates {
			if !e.running.Load() {
				return
			}
			pCtx, pCancel := context.WithTimeout(context.Background(), 4500*time.Millisecond)
			win, pErr := e.probeWarpEndpoint(pCtx, ep, privHex, peerHex, localAddr, reservedBytes, baseJunk)
			pCancel()
			if pErr == nil && win != nil {
				e.warpMu.Lock()
				if !e.running.Load() {
					e.warpMu.Unlock()
					win.dev.Close()
					return
				}
				oldDev := e.wgDevice
				e.wgDevice = win.dev
				e.wgNet = win.net
				e.warpMu.Unlock()
				if oldDev != nil {
					time.AfterFunc(15*time.Second, func() {
						defer func() { _ = recover() }()
						oldDev.Close()
					})
				}
				e.activeWarpEP.Store(win.ep)
				e.markConnected("Aether متصل ("+win.ep+")", true)
				fails = 0
				recoveryMisses = 0
				recovered = true
				break
			}
		}

		if !recovered && e.running.Load() {
			recoveryMisses++
			if recoveryMisses < 2 {
				select {
				case <-e.stopCh:
					return
				case <-time.After(2 * time.Second):
				}
				continue
			}
			e.markFailed(
				"مسیر UDP Aether توسط اپراتور مسدود یا قطع شد؛ لطفاً دوباره متصل شوید یا حالت MASQUE H2 را انتخاب کنید.",
				"قطع مسیر Aether",
			)
			return
		}
	}
}

// mciMultiBind maintains a single stable UDP socket (preventing mid-stream NAT/peer
// disconnections) and emits compact AetherNoize pre-handshake mimicry packets on Init.
type mciMultiBind struct {
	slotsMu     sync.RWMutex
	slots       []conn.Bind
	reserved    [3]byte
	sendDecoys  bool
	decoyActive atomic.Bool
	closed      atomic.Bool
}

func newMciMultiBind(reserved [3]byte, sendDecoys bool) *mciMultiBind {
	slots := []conn.Bind{conn.NewDefaultBind()}
	return &mciMultiBind{
		slots:      slots,
		reserved:   reserved,
		sendDecoys: sendDecoys,
	}
}

func (b *mciMultiBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	if b.closed.Load() {
		return nil, 0, errors.New("mci bind closed")
	}
	b.slotsMu.RLock()
	var primary conn.Bind
	if len(b.slots) > 0 {
		primary = b.slots[0]
	}
	b.slotsMu.RUnlock()
	if primary == nil {
		return nil, 0, errors.New("no udp slot")
	}

	fns, actualPort, err := primary.Open(port)
	if err != nil {
		return nil, 0, err
	}
	wrapped := make([]conn.ReceiveFunc, len(fns))
	for i, fn := range fns {
		origFn := fn
		wrapped[i] = func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
			n, rErr := origFn(packets, sizes, eps)
			for j := 0; j < n; j++ {
				if sizes[j] >= 4 && packets[j][0] >= 1 && packets[j][0] <= 4 {
					packets[j][1] = 0
					packets[j][2] = 0
					packets[j][3] = 0
				}
			}
			return n, rErr
		}
	}
	return wrapped, actualPort, nil
}

func (b *mciMultiBind) Close() error {
	b.closed.Store(true)
	b.slotsMu.Lock()
	slots := b.slots
	b.slots = nil
	b.slotsMu.Unlock()

	var firstErr error
	for _, s := range slots {
		if s != nil {
			if err := s.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

func (b *mciMultiBind) SetMark(mark uint32) error {
	if b.closed.Load() {
		return nil
	}
	b.slotsMu.RLock()
	var s0 conn.Bind
	if len(b.slots) > 0 {
		s0 = b.slots[0]
	}
	b.slotsMu.RUnlock()
	if s0 == nil {
		return nil
	}
	return s0.SetMark(mark)
}

func (b *mciMultiBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	b.slotsMu.RLock()
	var s0 conn.Bind
	if !b.closed.Load() && len(b.slots) > 0 {
		s0 = b.slots[0]
	}
	b.slotsMu.RUnlock()
	if s0 == nil {
		return nil, errors.New("no open udp slots")
	}
	return s0.ParseEndpoint(s)
}

func (b *mciMultiBind) BatchSize() int {
	b.slotsMu.RLock()
	var s0 conn.Bind
	if !b.closed.Load() && len(b.slots) > 0 {
		s0 = b.slots[0]
	}
	b.slotsMu.RUnlock()
	if s0 == nil {
		return 1
	}
	return s0.BatchSize()
}

func buildMciQuicInitialDecoy(size int) []byte {
	if size < 64 {
		size = 64
	}
	pkt := make([]byte, size)
	_, _ = rand.Read(pkt)
	pkt[0] = 0xc3
	pkt[1] = 0x00
	pkt[2] = 0x00
	pkt[3] = 0x00
	pkt[4] = 0x01
	pkt[5] = 0x08
	pkt[14] = 0x08
	pkt[23] = 0x00
	return pkt
}

func buildAetherQuicV2BaitDecoy(size int) []byte {
	if size < 1200 {
		size = 1200
	}
	pkt := make([]byte, size)
	_, _ = rand.Read(pkt)
	pkt[0] = 0xc0 | (pkt[0] & 0x0f)
	pkt[1] = 0x6b
	pkt[2] = 0x33
	pkt[3] = 0x43
	pkt[4] = 0xcf
	pkt[5] = 0x08
	pkt[14] = 0x08
	return pkt
}

func buildMciQuicShortDecoy(size int) []byte {
	if size < 48 {
		size = 48
	}
	pkt := make([]byte, size)
	_, _ = rand.Read(pkt)
	pkt[0] = 0x43 | (pkt[0] & 0x3b)
	return pkt
}

func buildMciStunDecoy(size int) []byte {
	if size < 36 {
		size = 36
	}
	if size%4 != 0 {
		size += 4 - (size % 4)
	}
	pkt := make([]byte, size)
	_, _ = rand.Read(pkt)
	pkt[0] = 0x00
	pkt[1] = 0x01
	attrLen := uint16(size - 20)
	binary.BigEndian.PutUint16(pkt[2:4], attrLen)
	pkt[4] = 0x21
	pkt[5] = 0x12
	pkt[6] = 0xa4
	pkt[7] = 0x42
	if attrLen >= 4 {
		binary.BigEndian.PutUint16(pkt[20:22], 0x8022)
		binary.BigEndian.PutUint16(pkt[22:24], attrLen-4)
	}
	return pkt
}

func buildMciDnsDecoy() []byte {
	pkt := []byte{
		0x3a, 0x7c, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x03, 'w', 'w', 'w', 0x0a, 'c', 'l', 'o', 'u', 'd', 'f', 'l', 'a', 'r', 'e', 0x03, 'c', 'o', 'm', 0x00,
		0x00, 0x01, 0x00, 0x01,
	}
	var id [2]byte
	_, _ = rand.Read(id[:])
	pkt[0] = id[0]
	pkt[1] = id[1]
	return pkt
}

func buildAetherCrLfDecoy() []byte {
	ts := time.Now().Unix()
	var buf [12]byte
	binary.BigEndian.PutUint64(buf[4:], uint64(ts))
	buf[0] = '\r'
	buf[1] = '\n'
	buf[2] = 'C'
	buf[3] = 'F'
	return buf[:]
}

func buildAetherHttpPostDecoy() []byte {
	return []byte("POST /submit HTTP/1.1\r\nHost: www.cloudflare.com\r\nContent-Length: 0\r\n\r\n")
}

func buildAetherNoizeMimicryPackets() [][]byte {
	return [][]byte{
		buildAetherCrLfDecoy(),
		buildAetherHttpPostDecoy(),
		buildMciStunDecoy(48 + int(mciRandByte()%24)),
		buildMciDnsDecoy(),
		buildMciQuicInitialDecoy(256 + int(mciRandByte()%128)),
		buildMciQuicShortDecoy(72 + int(mciRandByte()%48)),
	}
}

func (b *mciMultiBind) emitDecoyBurstAsync(slot conn.Bind, ep conn.Endpoint) {
	if b.closed.Load() || slot == nil || ep == nil || !b.sendDecoys {
		return
	}
	if !b.decoyActive.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer func() { _ = recover() }()
		defer b.decoyActive.Store(false)
		for _, pkt := range buildAetherNoizeMimicryPackets() {
			if b.closed.Load() {
				return
			}
			_ = slot.Send([][]byte{pkt}, ep)
			time.Sleep(time.Duration(2+int(mciRandByte()%6)) * time.Millisecond)
		}
	}()
}

func (b *mciMultiBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	if b.closed.Load() || ep == nil || len(bufs) == 0 {
		return nil
	}

	b.slotsMu.RLock()
	var activeSlot conn.Bind
	if !b.closed.Load() && len(b.slots) > 0 {
		activeSlot = b.slots[0]
	}
	b.slotsMu.RUnlock()

	if activeSlot == nil || b.closed.Load() {
		return nil
	}

	isHandshakeInit := false
	for _, p := range bufs {
		if len(p) >= 4 && p[0] == 1 {
			isHandshakeInit = true
			break
		}
	}
	if isHandshakeInit && b.sendDecoys {
		b.emitDecoyBurstAsync(activeSlot, ep)
	}

	outBufs := bufs
	if (b.reserved[0] | b.reserved[1] | b.reserved[2]) != 0 {
		outBufs = make([][]byte, len(bufs))
		for i, p := range bufs {
			if len(p) >= 4 {
				cp := append([]byte(nil), p...)
				cp[1] = b.reserved[0]
				cp[2] = b.reserved[1]
				cp[3] = b.reserved[2]
				outBufs[i] = cp
			} else {
				outBufs[i] = p
			}
		}
	}

	return activeSlot.Send(outBufs, ep)
}

func probeMciHTTPData(ctx context.Context, tnet *netstack.Net) error {
	if tnet == nil {
		return errors.New("nil netstack")
	}
	c, dErr := tnet.DialContext(ctx, "tcp", "1.1.1.1:443")
	if dErr == nil {
		tConn := tls.Client(c, &tls.Config{
			ServerName: "cloudflare-dns.com",
			MinVersion: tls.VersionTLS12,
			RootCAs:    getRamerVerifiedRootCAs(),
		})
		if hErr := tConn.HandshakeContext(ctx); hErr == nil {
			dl := time.Now().Add(3800 * time.Millisecond)
			if ctxDl, ok := ctx.Deadline(); ok && ctxDl.Before(dl) {
				dl = ctxDl
			}
			_ = tConn.SetDeadline(dl)
			req := "GET /cdn-cgi/trace HTTP/1.1\r\nHost: 1.1.1.1\r\nConnection: close\r\n\r\n"
			if _, wErr := tConn.Write([]byte(req)); wErr == nil {
				acc := make([]byte, 0, 2048)
				var rbuf [1024]byte
				for len(acc) < 2048 {
					rn, rErr := tConn.Read(rbuf[:])
					if rn > 0 {
						acc = append(acc, rbuf[:rn]...)
						if bytes.Contains(acc, []byte("ip=")) &&
							(bytes.Contains(acc, []byte("ts=")) || bytes.Contains(acc, []byte("loc=")) || bytes.Contains(acc, []byte("colo="))) {
							_ = tConn.Close()
							return nil
						}
					}
					if rErr != nil {
						break
					}
				}
			}
		}
		_ = tConn.Close()
	}

	if ctx.Err() != nil {
		return ctx.Err()
	}
	c2, dErr2 := tnet.DialContext(ctx, "tcp", "1.0.0.1:443")
	if dErr2 != nil {
		if dErr != nil {
			return dErr
		}
		return dErr2
	}
	tConn2 := tls.Client(c2, &tls.Config{
		ServerName: "1.0.0.1",
		MinVersion: tls.VersionTLS12,
		RootCAs:    getRamerVerifiedRootCAs(),
	})
	defer tConn2.Close()
	if hErr2 := tConn2.HandshakeContext(ctx); hErr2 != nil {
		return hErr2
	}
	dl2 := time.Now().Add(3200 * time.Millisecond)
	if ctxDl, ok := ctx.Deadline(); ok && ctxDl.Before(dl2) {
		dl2 = ctxDl
	}
	_ = tConn2.SetDeadline(dl2)
	req2 := "GET /cdn-cgi/trace HTTP/1.1\r\nHost: 1.0.0.1\r\nConnection: close\r\n\r\n"
	if _, wErr2 := tConn2.Write([]byte(req2)); wErr2 != nil {
		return wErr2
	}
	acc2 := make([]byte, 0, 2048)
	var rbuf2 [1024]byte
	for len(acc2) < 2048 {
		rn2, rErr2 := tConn2.Read(rbuf2[:])
		if rn2 > 0 {
			acc2 = append(acc2, rbuf2[:rn2]...)
			if bytes.Contains(acc2, []byte("ip=")) &&
				(bytes.Contains(acc2, []byte("ts=")) || bytes.Contains(acc2, []byte("loc=")) || bytes.Contains(acc2, []byte("colo="))) {
				return nil
			}
		}
		if rErr2 != nil {
			break
		}
	}
	return errors.New("mci http trace body empty (no bidirectional data)")
}

func (e *Engine) isAetherFastConnect() bool {
	return e != nil && e.profile.AetherFastConnect
}

// probeMciMasqueRealData confirms genuine bidirectional payload transfer (TLS trace body + sustained download)
// so broken MASQUE H2 tunnels that complete handshake/CONNECT with zero data are immediately rejected.
func probeMciMasqueRealData(ctx context.Context, tnet *netstack.Net) (int64, int64, error) {
	if tnet == nil {
		return 0, 0, errors.New("nil netstack")
	}
	t0 := time.Now()
	if err := probeMciHTTPData(ctx, tnet); err != nil {
		return 0, 0, err
	}
	rttMs := time.Since(t0).Milliseconds()
	if rttMs < 1 {
		rttMs = 1
	}

	speedCtx, speedCancel := context.WithTimeout(ctx, 2200*time.Millisecond)
	bps, sErr := probeMciNetstackSpeed(speedCtx, tnet, 8192, 512)
	speedCancel()
	if sErr != nil || bps <= 0 {
		// On carriers like MCI, DPI may let the tiny trace handshake pass while blackholing real payloads.
		// Reject any leg that cannot sustain real bidirectional download bytes instead of faking success.
		if sErr != nil {
			return 0, rttMs, fmt.Errorf("aether real data transfer probe failed: %w", sErr)
		}
		return 0, rttMs, errors.New("aether real data transfer probe returned 0 B/s")
	}
	return bps, rttMs, nil
}

type mciSpeedProbeTarget struct {
	addr string
	sni  string
	path string
	host string
}

var mciSpeedProbeTargets = []mciSpeedProbeTarget{
	{"104.16.123.96:443", "speed.cloudflare.com", "/__down?bytes=81920", "speed.cloudflare.com"},
	{"104.16.124.96:443", "speed.cloudflare.com", "/__down?bytes=81920", "speed.cloudflare.com"},
	{"162.159.135.42:443", "speed.cloudflare.com", "/__down?bytes=81920", "speed.cloudflare.com"},
}

func measureMciConnSpeed(ctx context.Context, raw net.Conn, pr mciSpeedProbeTarget, minBytes int, minTrailingBps int64) (int64, error) {
	if minBytes <= 0 {
		minBytes = mciProbeTargetBytes
	}
	tConn := tls.Client(raw, &tls.Config{
		ServerName: pr.sni,
		MinVersion: tls.VersionTLS12,
		RootCAs:    getRamerVerifiedRootCAs(),
	})
	if hErr := tConn.HandshakeContext(ctx); hErr != nil {
		_ = tConn.Close()
		return 0, hErr
	}
	dl := time.Now().Add(4200 * time.Millisecond)
	if ctxDl, ok := ctx.Deadline(); ok && ctxDl.Before(dl) {
		dl = ctxDl
	}
	_ = tConn.SetDeadline(dl)

	req := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nAccept-Encoding: identity\r\nUser-Agent: Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Chrome/124.0 Mobile Safari/537.36\r\nConnection: close\r\n\r\n", pr.path, pr.host)
	reqStart := time.Now()
	if _, wErr := tConn.Write([]byte(req)); wErr != nil {
		_ = tConn.Close()
		return 0, wErr
	}

	warmupCutoff := mciProbeWarmupBytes
	if minBytes <= warmupCutoff+4096 {
		warmupCutoff = minBytes / 3
	}

	buf := make([]byte, 8192)
	total := 0
	sawHTTP := false
	var tWarmup time.Time
	for {
		n, rErr := tConn.Read(buf)
		if n > 0 {
			if !sawHTTP && bytes.Contains(buf[:n], []byte("HTTP/")) {
				sawHTTP = true
			}
			total += n
			if sawHTTP && tWarmup.IsZero() && total >= warmupCutoff {
				tWarmup = time.Now()
			}
			if sawHTTP && !tWarmup.IsZero() && total > warmupCutoff && minTrailingBps > 0 {
				elapsedWarm := time.Since(tWarmup)
				if elapsedWarm >= 1800*time.Millisecond {
					curRate := int64(float64(total-warmupCutoff) / elapsedWarm.Seconds())
					if curRate < minTrailingBps/2 {
						_ = tConn.Close()
						return curRate, fmt.Errorf("mci early carrier throttle (%d B/s < %d B/s)", curRate, minTrailingBps)
					}
				}
			}
			if sawHTTP && total >= minBytes {
				_ = tConn.Close()
				totalDur := time.Since(reqStart).Seconds()
				if totalDur < 0.05 {
					totalDur = 0.05
				}
				overallBps := int64(float64(total) / totalDur)
				bps := overallBps
				if !tWarmup.IsZero() && total > warmupCutoff {
					trailDur := time.Since(tWarmup).Seconds()
					if trailDur < 0.03 {
						trailDur = 0.03
					}
					trailBps := int64(float64(total-warmupCutoff) / trailDur)
					if trailBps < bps {
						bps = trailBps
					}
				}
				if minTrailingBps > 0 && bps < minTrailingBps {
					return bps, fmt.Errorf("mci throttled after burst (%d B/s < %d B/s)", bps, minTrailingBps)
				}
				return bps, nil
			}
		}
		if rErr != nil {
			break
		}
	}
	_ = tConn.Close()
	return 0, fmt.Errorf("mci speed probe incomplete (%d/%d bytes)", total, minBytes)
}

func probeMciNetstackSpeed(ctx context.Context, tnet *netstack.Net, minBytes int, minTrailingBps int64) (int64, error) {
	if tnet == nil {
		return 0, errors.New("nil netstack")
	}
	var lastErr error
	for idx, pr := range mciSpeedProbeTargets {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		subCtx, subCancel := context.WithTimeout(ctx, 2800*time.Millisecond)
		if idx == len(mciSpeedProbeTargets)-1 {
			subCancel()
			subCtx, subCancel = context.WithTimeout(ctx, 3500*time.Millisecond)
		}
		c, dErr := tnet.DialContext(subCtx, "tcp", pr.addr)
		if dErr != nil {
			subCancel()
			lastErr = dErr
			continue
		}
		bps, err := measureMciConnSpeed(subCtx, c, pr, minBytes, minTrailingBps)
		subCancel()
		if err == nil {
			return bps, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("mci netstack speed check failed")
	}
	return 0, lastErr
}

func (e *Engine) probeMciWarpEndpointWithSpeed(
	ctx context.Context,
	ep string,
	privHex string,
	peerHex string,
	localAddr netip.Addr,
	reservedBytes [3]byte,
	sendDecoys bool,
	requireThroughput bool,
) (*warpProbeWin, int64, error) {
	tunDev, tnet, err := netstack.CreateNetTUN(
		[]netip.Addr{localAddr},
		[]netip.Addr{netip.MustParseAddr("1.1.1.1")},
		e.mciNetMTU(),
	)
	if err != nil {
		return nil, 0, err
	}

	bind := newMciMultiBind(reservedBytes, sendDecoys)
	dev := device.NewDevice(tunDev, bind, device.NewLogger(device.LogLevelSilent, ""))

	ipc := fmt.Sprintf(
		"private_key=%s\npublic_key=%s\nendpoint=%s\nallowed_ip=0.0.0.0/0\nallowed_ip=::/0\npersistent_keepalive_interval=15\n",
		privHex,
		peerHex,
		ep,
	)
	if err := dev.IpcSet(ipc); err != nil {
		dev.Close()
		return nil, 0, err
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, 0, err
	}
	if e.isAetherFastConnect() {
		return &warpProbeWin{ep: ep, dev: dev, net: tnet}, 0, nil
	}

	type probeRes struct {
		bps int64
		err error
	}
	probeDone := make(chan probeRes, 1)
	go func() {
		defer func() { _ = recover() }()
		if requireThroughput {
			bps, sErr := probeMciNetstackSpeed(ctx, tnet, mciProbeTargetBytes, mciMinSustainedBps)
			probeDone <- probeRes{bps: bps, err: sErr}
		} else {
			probeDone <- probeRes{bps: 0, err: probeMciHTTPData(ctx, tnet)}
		}
	}()

	select {
	case res := <-probeDone:
		if res.err == nil {
			return &warpProbeWin{ep: ep, dev: dev, net: tnet}, res.bps, nil
		}
		dev.Close()
		return nil, 0, res.err
	case <-ctx.Done():
		dev.Close()
		return nil, 0, ctx.Err()
	}
}

type mciSwarmLeg struct {
	id               string
	kind             string // "masque" | "wg"
	subProto         string // "h2" | "h3" for masque legs
	ep               string
	dev              *device.Device
	masqueClose      func()
	net              *netstack.Net
	cancel           context.CancelFunc
	createdAt        time.Time
	lastSpeedBps     atomic.Int64
	probeLatencyMs   atomic.Int64
	lastHealthyNano  atomic.Int64
	penaltyUntilNano atomic.Int64
	activeConns      atomic.Int32
	consecutiveFails atomic.Int32
	retired          atomic.Bool
	closedOnce       sync.Once
}

func (l *mciSwarmLeg) touchHealthy() {
	if l != nil {
		l.lastHealthyNano.Store(time.Now().UnixNano())
	}
}

func (l *mciSwarmLeg) closeNow() {
	if l == nil {
		return
	}
	l.retired.Store(true)
	l.closedOnce.Do(func() {
		if l.dev != nil {
			l.dev.Close()
		}
		if l.masqueClose != nil {
			l.masqueClose()
		}
		if l.cancel != nil {
			l.cancel()
		}
	})
}

func (l *mciSwarmLeg) dialTarget(ctx context.Context, targetAddr string) (net.Conn, error) {
	if l == nil || l.retired.Load() || l.net == nil {
		return nil, errors.New("aether leg unavailable")
	}
	c, err := l.net.DialContext(ctx, "tcp", targetAddr)
	if err == nil {
		l.touchHealthy()
	}
	return c, err
}

func (l *mciSwarmLeg) isHealthyNow() bool {
	if l == nil || l.retired.Load() {
		return false
	}
	return time.Now().UnixNano() >= l.penaltyUntilNano.Load()
}

func (l *mciSwarmLeg) penalize(dur time.Duration) {
	if l == nil {
		return
	}
	l.penaltyUntilNano.Store(time.Now().Add(dur).UnixNano())
}

func evaluateMciStreamTrickle(txBytes, rxBytes int64, txAge time.Duration, winRx int64, winAge time.Duration) bool {
	if txBytes >= 12288 && rxBytes < 512 && txAge > 3500*time.Millisecond {
		return true
	}
	if winRx >= 4096 && winAge >= 3200*time.Millisecond {
		bps := (winRx * int64(time.Second)) / int64(winAge)
		if bps < 6144 {
			return true
		}
	}
	return false
}

type mciTrackedConn struct {
	net.Conn
	leg          *mciSwarmLeg
	eng          *Engine
	txBytes      atomic.Int64
	rxBytes      atomic.Int64
	firstTxNano  atomic.Int64
	winStartNano atomic.Int64
	winRxBytes   atomic.Int64
	lastRxNano   atomic.Int64
	stalledOnce  atomic.Bool
	closeOnce    sync.Once
}

func (c *mciTrackedConn) triggerLegDemotion() {
	if c.stalledOnce.CompareAndSwap(false, true) && c.leg != nil {
		c.leg.penalize(20 * time.Second)
		if c.eng != nil {
			c.eng.triggerMciStall()
		}
	}
}

func (c *mciTrackedConn) Write(p []byte) (int, error) {
	if len(p) > 0 {
		now := time.Now().UnixNano()
		c.firstTxNano.CompareAndSwap(0, now)
		tx := c.txBytes.Add(int64(len(p)))
		rx := c.rxBytes.Load()
		ft := c.firstTxNano.Load()
		txAge := time.Duration(0)
		if ft > 0 && now > ft {
			txAge = time.Duration(now - ft)
		}
		ws := c.winStartNano.Load()
		winAge := time.Duration(0)
		if ws > 0 && now > ws {
			winAge = time.Duration(now - ws)
		}
		if evaluateMciStreamTrickle(tx, rx, txAge, c.winRxBytes.Load(), winAge) {
			c.triggerLegDemotion()
		}
	}
	return c.Conn.Write(p)
}

func (c *mciTrackedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		now := time.Now().UnixNano()
		rx := c.rxBytes.Add(int64(n))
		prev := c.lastRxNano.Swap(now)
		throttled := false
		if prev == 0 || now-prev > int64(2*time.Second) {
			c.winStartNano.Store(now)
			c.winRxBytes.Store(int64(n))
		} else {
			winRx := c.winRxBytes.Add(int64(n))
			ws := c.winStartNano.Load()
			if ws > 0 && now > ws {
				winAge := time.Duration(now - ws)
				if evaluateMciStreamTrickle(c.txBytes.Load(), rx, 0, winRx, winAge) {
					throttled = true
					c.triggerLegDemotion()
				}
			}
		}
		if !throttled && c.leg != nil && !c.stalledOnce.Load() {
			c.leg.lastHealthyNano.Store(now)
		}
	}
	return n, err
}

func (c *mciTrackedConn) CloseWrite() error {
	if wc, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return wc.CloseWrite()
	}
	return nil
}

func (c *mciTrackedConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		err = c.Conn.Close()
		if c.leg != nil {
			rem := c.leg.activeConns.Add(-1)
			if rem <= 0 && c.leg.retired.Load() {
				c.leg.closeNow()
			}
		}
	})
	return err
}

func (e *Engine) triggerMciStall() {
	if e.mciStallSig == nil {
		return
	}
	select {
	case e.mciStallSig <- struct{}{}:
	default:
	}
}

func (e *Engine) addMciSwarmLeg(leg *mciSwarmLeg) {
	if leg == nil {
		return
	}
	e.mciSwarmMu.Lock()
	if !e.running.Load() {
		e.mciSwarmMu.Unlock()
		leg.closeNow()
		return
	}
	e.mciLegs = append(e.mciLegs, leg)
	e.mciSwarmMu.Unlock()

	if leg.net != nil {
		e.warpMu.Lock()
		e.wgNet = leg.net
		e.warpMu.Unlock()
		if leg.ep != "" {
			e.activeWarpEP.Store(leg.ep)
		}
	}
	e.refreshMciConnectedBanner()
}

func (e *Engine) retireMciLeg(leg *mciSwarmLeg) {
	if leg == nil {
		return
	}
	leg.retired.Store(true)

	e.mciSwarmMu.Lock()
	kept := make([]*mciSwarmLeg, 0, len(e.mciLegs))
	for _, cur := range e.mciLegs {
		if cur != leg {
			kept = append(kept, cur)
		}
	}
	e.mciLegs = kept
	var replacementWg *netstack.Net
	for _, cur := range kept {
		if cur.kind == "masque" && cur.net != nil {
			replacementWg = cur.net
			break
		}
	}
	if replacementWg == nil {
		for _, cur := range kept {
			if cur.net != nil {
				replacementWg = cur.net
				break
			}
		}
	}
	e.mciSwarmMu.Unlock()

	e.warpMu.Lock()
	e.wgNet = replacementWg
	e.warpMu.Unlock()

	if leg.activeConns.Load() <= 0 {
		leg.closeNow()
	} else {
		time.AfterFunc(45*time.Second, leg.closeNow)
	}
}

func (e *Engine) closeAllMciLegs() {
	e.mciSwarmMu.Lock()
	legs := e.mciLegs
	e.mciLegs = nil
	e.mciSwarmMu.Unlock()
	for _, leg := range legs {
		leg.closeNow()
	}
}

func (e *Engine) getOrderedMciLegs() []*mciSwarmLeg {
	e.mciSwarmMu.Lock()
	if len(e.mciLegs) == 0 {
		e.mciSwarmMu.Unlock()
		return nil
	}
	snap := make([]*mciSwarmLeg, len(e.mciLegs))
	copy(snap, e.mciLegs)
	e.mciSwarmMu.Unlock()

	masqueHealthy := make([]*mciSwarmLeg, 0, len(snap))
	wgHealthy := make([]*mciSwarmLeg, 0, len(snap))
	penalized := make([]*mciSwarmLeg, 0, len(snap))
	for _, l := range snap {
		if l.retired.Load() {
			continue
		}
		if !l.isHealthyNow() {
			penalized = append(penalized, l)
			continue
		}
		if l.kind == "masque" {
			masqueHealthy = append(masqueHealthy, l)
		} else {
			wgHealthy = append(wgHealthy, l)
		}
	}

	rr := int(e.mciRR.Add(1) - 1)
	if len(masqueHealthy) > 1 {
		start := rr % len(masqueHealthy)
		rotated := make([]*mciSwarmLeg, len(masqueHealthy))
		for i := range masqueHealthy {
			rotated[i] = masqueHealthy[(start+i)%len(masqueHealthy)]
		}
		sort.SliceStable(rotated, func(i, j int) bool {
			ci, cj := rotated[i].activeConns.Load(), rotated[j].activeConns.Load()
			if ci != cj {
				return ci < cj
			}
			return rotated[i].lastSpeedBps.Load() > rotated[j].lastSpeedBps.Load()
		})
		masqueHealthy = rotated
	}
	if len(wgHealthy) > 1 {
		start := rr % len(wgHealthy)
		rotatedWg := make([]*mciSwarmLeg, len(wgHealthy))
		for i := range wgHealthy {
			rotatedWg[i] = wgHealthy[(start+i)%len(wgHealthy)]
		}
		wgHealthy = rotatedWg
	}

	out := make([]*mciSwarmLeg, 0, len(masqueHealthy)+len(wgHealthy)+len(penalized))
	out = append(out, masqueHealthy...)
	out = append(out, wgHealthy...)
	out = append(out, penalized...)
	return out
}

func (e *Engine) getActiveMciWgNet() *netstack.Net {
	for _, leg := range e.getOrderedMciLegs() {
		if leg.net != nil && leg.isHealthyNow() {
			return leg.net
		}
	}
	return e.getWgNet()
}

func (e *Engine) hasTcpOnlyActiveMasqueLeg() bool {
	legs := e.snapshotMciLegs()
	if len(legs) == 0 {
		return false
	}
	hasH2 := false
	hasH3OrWg := false
	for _, l := range legs {
		if l == nil || l.retired.Load() {
			continue
		}
		if l.kind == "wg" || (l.kind == "masque" && l.subProto == "h3") {
			hasH3OrWg = true
		} else if l.kind == "masque" {
			hasH2 = true
		}
	}
	return hasH2 && !hasH3OrWg
}

func (e *Engine) snapshotMciLegs() []*mciSwarmLeg {
	e.mciSwarmMu.Lock()
	defer e.mciSwarmMu.Unlock()
	out := make([]*mciSwarmLeg, len(e.mciLegs))
	copy(out, e.mciLegs)
	return out
}

func (e *Engine) refreshMciConnectedBanner() {
	legs := e.snapshotMciLegs()
	if len(legs) == 0 {
		return
	}
	h2Cnt := 0
	h3Cnt := 0
	wgCnt := 0
	bestBps := int64(0)
	firstEp := ""
	for _, l := range legs {
		if l.retired.Load() {
			continue
		}
		if l.kind == "masque" {
			if l.subProto == "h3" {
				h3Cnt++
			} else {
				h2Cnt++
			}
			if firstEp == "" && l.ep != "" {
				firstEp = l.ep
			}
		} else if l.kind == "wg" {
			wgCnt++
			if firstEp == "" && l.ep != "" {
				firstEp = l.ep
			}
		}
		if spd := l.lastSpeedBps.Load(); spd > bestBps {
			bestBps = spd
		}
	}
	if firstEp != "" {
		e.activeWarpEP.Store(firstEp)
	} else {
		e.activeWarpEP.Store("")
	}
	masqueCnt := h2Cnt + h3Cnt
	masqueProtoLabel := "MASQUE H2"
	if h3Cnt > 0 && h2Cnt > 0 {
		masqueProtoLabel = "MASQUE H3+H2"
	} else if h3Cnt > 0 {
		masqueProtoLabel = "MASQUE H3"
	}

	protoTag := ""
	switch strings.ToLower(strings.TrimSpace(e.profile.AetherProto)) {
	case "warp-in-masque":
		protoTag = "Gool WG-in-MASQUE"
	case "warp-in-warp":
		protoTag = "Gool WG-in-WG"
	case "masque-in-masque":
		protoTag = "Gool MASQUE²"
	}

	modeTitle := "خودکار"
	switch strings.ToLower(strings.TrimSpace(e.profile.Regime)) {
	case "auto":
		modeTitle = "خودکار"
	case "normal":
		modeTitle = "عادی"
	case "severe":
		modeTitle = "شدید"
	case "blackout":
		modeTitle = "اختلال ۱۸ و ۱۹ دی"
	case "masque", "mci":
		modeTitle = "MASQUE"
	case "extreme":
		modeTitle = "فیلترینگ شدید"
	}

	if protoTag != "" {
		e.markConnected(fmt.Sprintf("Aether %s متصل · %s (%s)", modeTitle, protoTag, firstEp), true)
	} else if masqueCnt >= 2 && wgCnt > 0 {
		e.markConnected(fmt.Sprintf("Aether %s متصل · چندمسیره (%d MASQUE + WG)", modeTitle, masqueCnt), true)
	} else if masqueCnt >= 2 {
		e.markConnected(fmt.Sprintf("Aether %s متصل · %s چندمسیره (%d کانال)", modeTitle, masqueProtoLabel, masqueCnt), true)
	} else if masqueCnt == 1 && wgCnt > 0 {
		e.markConnected(fmt.Sprintf("Aether %s متصل · %s + WireGuard (%s)", modeTitle, masqueProtoLabel, firstEp), true)
	} else if masqueCnt == 1 {
		e.markConnected(fmt.Sprintf("Aether %s متصل · %s (%s)", modeTitle, masqueProtoLabel, firstEp), true)
	} else if wgCnt >= 2 {
		e.markConnected(fmt.Sprintf("Aether %s متصل · چندمسیره (%d WireGuard)", modeTitle, wgCnt), true)
	} else if firstEp != "" {
		if bestBps > 0 {
			e.markConnected(fmt.Sprintf("Aether %s متصل (%s · %d KB/s)", modeTitle, firstEp, bestBps/1024), true)
		} else {
			e.markConnected(fmt.Sprintf("Aether %s متصل (%s)", modeTitle, firstEp), true)
		}
	} else {
		e.markConnected(fmt.Sprintf("Aether %s متصل", modeTitle), true)
	}
}

func (e *Engine) handleMciWarpStream(conn net.Conn, targetAddr string) {
	legs := e.getOrderedMciLegs()
	var remote net.Conn
	var usedLeg *mciSwarmLeg

	maxLegAttempts := 3
	legDialTimeout := 7 * time.Second
	if strings.EqualFold(strings.TrimSpace(e.profile.Regime), "blackout") {
		maxLegAttempts = 4
		legDialTimeout = 4500 * time.Millisecond
	}
	for idx, leg := range legs {
		if idx >= maxLegAttempts || !e.running.Load() {
			break
		}
		ctx, cancel := e.contextWithStopTimeout(legDialTimeout)
		c, err := leg.dialTarget(ctx, targetAddr)
		cancel()
		if err == nil && c != nil {
			remote = c
			usedLeg = leg
			leg.consecutiveFails.Store(0)
			break
		}
		failThreshold := int32(2)
		if e.isChildUpstream {
			failThreshold = 6
		}
		if fails := leg.consecutiveFails.Add(1); fails >= failThreshold {
			leg.penalize(15 * time.Second)
			e.triggerMciStall()
		}
	}

	if remote == nil && e.running.Load() {
		if curNet := e.getWgNet(); curNet != nil && e.warpReady.Load() {
			ctx, cancel := e.contextWithStopTimeout(9 * time.Second)
			wgConn, err := curNet.DialContext(ctx, "tcp", targetAddr)
			cancel()
			if err == nil {
				remote = wgConn
			}
		}
	}

	if remote == nil {
		replySocks5Outcome(conn, 0x04)
		return
	}

	var wrapped net.Conn = remote
	if usedLeg != nil {
		usedLeg.activeConns.Add(1)
		wrapped = &mciTrackedConn{Conn: remote, leg: usedLeg, eng: e}
	}
	defer wrapped.Close()

	replySocks5Outcome(conn, 0x00)
	if fErr := flushPeekedToRemote(conn, wrapped); fErr != nil {
		return
	}
	e.pipeMciBidirectional(conn, wrapped)
}

func (e *Engine) pipeMciBidirectional(client net.Conn, remote net.Conn) {
	tuneTcpConnForSpeed(client)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer func() { _ = recover() }()
		defer wg.Done()
		bp := socksCopyBufPool.Get().(*[]byte)
		defer socksCopyBufPool.Put(bp)
		n, _ := io.CopyBuffer(remote, client, *bp)
		e.bytesUp.Add(n)
		if n > 0 {
			e.lastFlowNano.Store(time.Now().UnixNano())
		}
		if wc, ok := remote.(interface{ CloseWrite() error }); ok {
			_ = wc.CloseWrite()
		} else {
			_ = remote.SetReadDeadline(time.Now().Add(4 * time.Second))
		}
	}()
	go func() {
		defer func() { _ = recover() }()
		defer wg.Done()
		bp := socksCopyBufPool.Get().(*[]byte)
		defer socksCopyBufPool.Put(bp)
		n, _ := io.CopyBuffer(client, remote, *bp)
		e.bytesDown.Add(n)
		if n > 0 {
			e.lastFlowNano.Store(time.Now().UnixNano())
		}
		if wc, ok := client.(interface{ CloseWrite() error }); ok {
			_ = wc.CloseWrite()
		} else {
			_ = client.Close()
		}
	}()
	wg.Wait()
}

type mciMasqueIdentity struct {
	clientCert    tls.Certificate
	serverPub     *ecdsa.PublicKey
	localIPv4     netip.Addr
	localIPv6     netip.Addr
	endpoints     []string
	ipv6Endpoints []string
}

func appendMciVarint(b []byte, v uint64) []byte {
	switch {
	case v <= 0x3f:
		return append(b, byte(v))
	case v <= 0x3fff:
		return append(b, byte(0x40|(v>>8)), byte(v))
	case v <= 0x3fffffff:
		return append(b, byte(0x80|(v>>24)), byte(v>>16), byte(v>>8), byte(v))
	default:
		return append(b,
			byte(0xc0|(v>>56)),
			byte(v>>48),
			byte(v>>40),
			byte(v>>32),
			byte(v>>24),
			byte(v>>16),
			byte(v>>8),
			byte(v),
		)
	}
}

func parseMciVarint(buf []byte) (val uint64, n int, ok bool) {
	if len(buf) == 0 {
		return 0, 0, false
	}
	n = 1 << (buf[0] >> 6)
	if len(buf) < n {
		return 0, 0, false
	}
	val = uint64(buf[0] & 0x3f)
	for i := 1; i < n; i++ {
		val = (val << 8) | uint64(buf[i])
	}
	return val, n, true
}

func parseMciCapsule(buf []byte) (capsuleType uint64, payload []byte, consumed int, ok bool, err error) {
	capsuleType, typeLen, okType := parseMciVarint(buf)
	if !okType {
		return 0, nil, 0, false, nil
	}
	payloadLen, lenBytes, okLen := parseMciVarint(buf[typeLen:])
	if !okLen {
		return 0, nil, 0, false, nil
	}
	if payloadLen > 65536 {
		return 0, nil, 0, false, errors.New("masque capsule too large")
	}
	headerLen := typeLen + lenBytes
	totalLen := headerLen + int(payloadLen)
	if len(buf) < totalLen {
		return 0, nil, 0, false, nil
	}
	return capsuleType, buf[headerLen:totalLen], totalLen, true, nil
}

func buildMciDatagramCapsule(ipPkt []byte) []byte {
	frame := make([]byte, 0, 4+len(ipPkt))
	frame = appendMciVarint(frame, 0)
	frame = appendMciVarint(frame, uint64(len(ipPkt)))
	frame = append(frame, ipPkt...)
	return frame
}

func appendMciDatagramCapsule(out []byte, ipPkt []byte) []byte {
	out = appendMciVarint(out, 0)
	out = appendMciVarint(out, uint64(len(ipPkt)))
	return append(out, ipPkt...)
}

func stripMciDatagramContext(payload []byte) ([]byte, bool) {
	if len(payload) == 0 {
		return nil, false
	}
	if ctxID, n, ok := parseMciVarint(payload); ok && ctxID == 0 {
		inner := payload[n:]
		if len(inner) >= 20 {
			ver := inner[0] >> 4
			if ver == 4 || ver == 6 {
				return inner, true
			}
		}
	}
	if len(payload) >= 20 {
		ver := payload[0] >> 4
		if ver == 4 || ver == 6 {
			return payload, true
		}
	}
	return nil, false
}

func generateMciMasqueClientCert() (tls.Certificate, string, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	spkiDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 120)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil || serial.Sign() <= 0 {
		serial = big.NewInt(time.Now().UnixNano())
	}
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "consumer-masque.cloudflareclient.com"},
		NotBefore:    time.Now().Add(-1 * time.Hour),
		NotAfter:     time.Now().Add(48 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	certDER, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	cert := tls.Certificate{
		Certificate: [][]byte{certDER},
		PrivateKey:  priv,
	}
	return cert, base64.StdEncoding.EncodeToString(spkiDER), nil
}

func decodeMciServerECDSAPubKey(pemStr string) *ecdsa.PublicKey {
	block, _ := pem.Decode([]byte(strings.TrimSpace(pemStr)))
	if block == nil {
		return nil
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil
	}
	ecPub, ok := pub.(*ecdsa.PublicKey)
	if !ok {
		return nil
	}
	return ecPub
}

// mciCapsulePipe provides a non-blocking buffered byte pipe for RFC 9484 CONNECT-IP capsules.
type mciCapsulePipe struct {
	mu     sync.Mutex
	cond   *sync.Cond
	buf    []byte
	closed bool
}

func newMciCapsulePipe() *mciCapsulePipe {
	p := &mciCapsulePipe{buf: make([]byte, 0, 64*1024)}
	p.cond = sync.NewCond(&p.mu)
	return p
}

func (p *mciCapsulePipe) Write(data []byte) (int, error) {
	if len(data) == 0 {
		return 0, nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for len(p.buf) >= 256*1024 && !p.closed {
		p.cond.Wait()
	}
	if p.closed {
		return 0, io.ErrClosedPipe
	}
	p.buf = append(p.buf, data...)
	p.cond.Signal()
	return len(data), nil
}

func (p *mciCapsulePipe) Read(out []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for len(p.buf) == 0 && !p.closed {
		p.cond.Wait()
	}
	if len(p.buf) == 0 && p.closed {
		return 0, io.EOF
	}
	n := copy(out, p.buf)
	if n == len(p.buf) {
		p.buf = p.buf[:0]
	} else {
		copy(p.buf, p.buf[n:])
		p.buf = p.buf[:len(p.buf)-n]
	}
	p.cond.Broadcast()
	return n, nil
}

func (p *mciCapsulePipe) Close() error {
	p.mu.Lock()
	if !p.closed {
		p.closed = true
		p.cond.Broadcast()
	}
	p.mu.Unlock()
	return nil
}

// buildMciMasqueCandidateList places explicit user/saved preferences first ONLY when specified,
// then interleaves diverse clean Cloudflare subnets across ports 443, 8443, 4443, 8095.
func buildMciMasqueCandidateList(enrolledHost string, preferred ...string) []string {
	ports := []string{"443", "8443", "4443", "8095"}
	hosts := make([]string, 0, len(mciMasqueSubnets)+4)
	seenHost := make(map[string]bool, len(mciMasqueSubnets)+4)
	addHost := func(h string) {
		clean := strings.Trim(strings.TrimSpace(h), "[]")
		if clean != "" && !seenHost[clean] {
			seenHost[clean] = true
			hosts = append(hosts, clean)
		}
	}

	seenEp := make(map[string]bool, 40)
	out := make([]string, 0, 40)
	addEp := func(ep string) {
		norm := normalizeAetherMaskEndpoint(ep)
		if norm != "" && !seenEp[norm] {
			seenEp[norm] = true
			out = append(out, norm)
		}
	}

	for _, rawPref := range preferred {
		trimmed := strings.TrimSpace(rawPref)
		if trimmed == "" {
			continue
		}
		normPref := normalizeAetherMaskEndpoint(trimmed)
		if normPref != "" {
			if h, _, err := net.SplitHostPort(normPref); err == nil && h != "" {
				addHost(h)
			}
			addEp(normPref)
		}
	}

	for _, subHost := range mciMasqueSubnets {
		addHost(subHost)
	}
	addHost(enrolledHost)

	for pi, port := range ports {
		for hi := range hosts {
			h := hosts[(hi+pi)%len(hosts)]
			addEp(net.JoinHostPort(h, port))
		}
	}
	for _, ep := range mciMasqueEndpoints {
		addEp(ep)
	}
	return out
}

// enrollMciMasqueIdentity races all Cloudflare MASQUE registration URLs concurrently
// so blocked/throttled endpoints never stall startup sequentially.
func enrollMciMasqueIdentity(ctx context.Context) (*mciMasqueIdentity, error) {
	return enrollMciMasqueIdentityWithDialer(ctx, nil)
}

func enrollMciMasqueIdentityWithDialer(
	ctx context.Context,
	dialFn func(ctx context.Context, network, addr string) (net.Conn, error),
) (*mciMasqueIdentity, error) {
	clientCert, spkiB64, err := generateMciMasqueClientCert()
	if err != nil {
		return nil, err
	}
	_, wgPubB64, err := GenerateX25519KeyPair()
	if err != nil {
		return nil, err
	}

	regBody, _ := json.Marshal(map[string]string{
		"key":           wgPubB64,
		"install_id":    "",
		"fcm_token":     "",
		"tos":           time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		"model":         "PC",
		"serial_number": "",
		"locale":        "en_US",
	})
	patchBody, _ := json.Marshal(map[string]string{
		"key":         spkiB64,
		"key_type":    "secp256r1",
		"tunnel_type": "masque",
	})

	bases := []struct {
		baseURL  string
		hostHdr  string
		fragSize int
	}{
		{"https://104.24.4.6/v0a4471/reg", "api.devices.cloudflare.com", 0},
		{"https://104.18.0.6/v0a4471/reg", "api.devices.cloudflare.com", 0},
		{"https://162.159.199.186/v0a4471/reg", "api.cloudflareclient.com", 5},
		{"https://162.159.198.183/v0a4471/reg", "api.cloudflareclient.com", 5},
		{"https://162.159.198.2/v0a4471/reg", "api.cloudflareclient.com", 5},
		{"https://162.159.198.111/v0a4471/reg", "api.cloudflareclient.com", 5},
		{"https://188.114.97.3/v0a4471/reg", "api.cloudflareclient.com", 5},
		{"https://api.cloudflareclient.com/v0a4471/reg", "api.cloudflareclient.com", 0},
	}

	raceCtx, raceCancel := context.WithCancel(ctx)
	defer raceCancel()

	type enrollRes struct {
		id  *mciMasqueIdentity
		err error
	}
	resCh := make(chan enrollRes, len(bases))
	var wg sync.WaitGroup

	for _, att := range bases {
		wg.Add(1)
		go func(baseURL, hostHdr string, fragSize int) {
			defer func() { _ = recover() }()
			defer wg.Done()

			if raceCtx.Err() != nil {
				return
			}
			client := newCleanCloudflareHTTPClientWithDialer(fragSize, dialFn, hostHdr)
			req, reqErr := http.NewRequestWithContext(raceCtx, "POST", baseURL, bytes.NewReader(regBody))
			if reqErr != nil {
				resCh <- enrollRes{err: reqErr}
				return
			}
			req.Host = hostHdr
			req.Header.Set("Content-Type", "application/json; charset=UTF-8")
			req.Header.Set("User-Agent", "WARP for Android")
			req.Header.Set("CF-Client-Version", "a-6.35-4471")

			resp, doErr := client.Do(req)
			if doErr != nil {
				resCh <- enrollRes{err: doErr}
				return
			}
			rawReg, readErr := io.ReadAll(io.LimitReader(resp.Body, 32768))
			_ = resp.Body.Close()
			if resp.StatusCode < 200 || resp.StatusCode >= 300 || readErr != nil {
				resCh <- enrollRes{err: fmt.Errorf("masque reg status %d", resp.StatusCode)}
				return
			}

			var regParsed struct {
				ID    string `json:"id"`
				Token string `json:"token"`
			}
			if jErr := json.Unmarshal(rawReg, &regParsed); jErr != nil || regParsed.ID == "" || regParsed.Token == "" {
				resCh <- enrollRes{err: errors.New("invalid masque reg payload")}
				return
			}

			patchReq, pReqErr := http.NewRequestWithContext(raceCtx, "PATCH", baseURL+"/"+regParsed.ID, bytes.NewReader(patchBody))
			if pReqErr != nil {
				resCh <- enrollRes{err: pReqErr}
				return
			}
			patchReq.Host = hostHdr
			patchReq.Header.Set("Content-Type", "application/json; charset=UTF-8")
			patchReq.Header.Set("User-Agent", "WARP for Android")
			patchReq.Header.Set("CF-Client-Version", "a-6.35-4471")
			patchReq.Header.Set("Authorization", "Bearer "+regParsed.Token)

			pResp, pErr := client.Do(patchReq)
			if pErr != nil {
				resCh <- enrollRes{err: pErr}
				return
			}
			rawPatch, pReadErr := io.ReadAll(io.LimitReader(pResp.Body, 65536))
			_ = pResp.Body.Close()
			if pResp.StatusCode < 200 || pResp.StatusCode >= 300 || pReadErr != nil {
				resCh <- enrollRes{err: fmt.Errorf("masque patch status %d", pResp.StatusCode)}
				return
			}

			var patchParsed struct {
				Config struct {
					Interface struct {
						Addresses struct {
							V4 string `json:"v4"`
							V6 string `json:"v6"`
						} `json:"addresses"`
					} `json:"interface"`
					Peers []struct {
						PublicKey string `json:"public_key"`
						Endpoint  struct {
							V4 string `json:"v4"`
							V6 string `json:"v6"`
						} `json:"endpoint"`
					} `json:"peers"`
				} `json:"config"`
			}
			if jErr := json.Unmarshal(rawPatch, &patchParsed); jErr != nil {
				resCh <- enrollRes{err: jErr}
				return
			}

			v4Str := strings.TrimSpace(strings.Split(patchParsed.Config.Interface.Addresses.V4, "/")[0])
			localV4, addrErr := netip.ParseAddr(v4Str)
			if addrErr != nil {
				localV4 = netip.MustParseAddr("172.16.0.2")
			}
			var localV6 netip.Addr
			if v6Str := strings.TrimSpace(strings.Split(patchParsed.Config.Interface.Addresses.V6, "/")[0]); v6Str != "" {
				if parsedV6, v6Err := netip.ParseAddr(v6Str); v6Err == nil && parsedV6.Is6() {
					localV6 = parsedV6
				}
			}

			var serverPub *ecdsa.PublicKey
			enrolledHost := ""
			var enrolledV6 []string
			if len(patchParsed.Config.Peers) > 0 {
				serverPub = decodeMciServerECDSAPubKey(patchParsed.Config.Peers[0].PublicKey)
				epRaw := strings.TrimSpace(patchParsed.Config.Peers[0].Endpoint.V4)
				if h, _, splitErr := net.SplitHostPort(epRaw); splitErr == nil {
					enrolledHost = h
				} else if ip := net.ParseIP(epRaw); ip != nil {
					enrolledHost = ip.String()
				}
				epV6Raw := strings.TrimSpace(patchParsed.Config.Peers[0].Endpoint.V6)
				if epV6Raw != "" {
					if normV6 := normalizeAetherMaskEndpoint(epV6Raw); normV6 != "" && isIPv6MaskEndpoint(normV6) {
						enrolledV6 = append(enrolledV6, normV6)
					}
					h6 := strings.Trim(epV6Raw, "[]")
					if h, _, splitErr := net.SplitHostPort(epV6Raw); splitErr == nil {
						h6 = strings.Trim(h, "[]")
					}
					if ip6 := net.ParseIP(h6); ip6 != nil && ip6.To4() == nil {
						enrolledV6 = append(enrolledV6, net.JoinHostPort(ip6.String(), "443"))
					}
				}
			}

			resCh <- enrollRes{
				id: &mciMasqueIdentity{
					clientCert:    clientCert,
					serverPub:     serverPub,
					localIPv4:     localV4,
					localIPv6:     localV6,
					endpoints:     buildMciMasqueCandidateList(enrolledHost),
					ipv6Endpoints: enrolledV6,
				},
			}
		}(att.baseURL, att.hostHdr, att.fragSize)
	}

	go func() {
		defer func() { _ = recover() }()
		wg.Wait()
		close(resCh)
	}()

	var lastErr error
	for {
		select {
		case res, ok := <-resCh:
			if !ok {
				if lastErr == nil {
					lastErr = errors.New("masque enrollment failed")
				}
				return nil, lastErr
			}
			if res.err == nil && res.id != nil {
				raceCancel()
				return res.id, nil
			}
			if res.err != nil {
				lastErr = res.err
			}
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

func (e *Engine) getOrEnrollMciMasque(ctx context.Context) (*mciMasqueIdentity, error) {
	e.mciMasqueMu.Lock()
	cached := e.mciMasqueID
	e.mciMasqueMu.Unlock()
	if cached != nil {
		return cached, nil
	}
	id, err := enrollMciMasqueIdentity(ctx)
	if err != nil {
		return nil, err
	}
	e.mciMasqueMu.Lock()
	if e.mciMasqueID == nil {
		e.mciMasqueID = id
	} else {
		id = e.mciMasqueID
	}
	e.mciMasqueMu.Unlock()
	return id, nil
}

func (e *Engine) dialMciMasqueLeg(ctx context.Context, id *mciMasqueIdentity, epAddr, legID string) (*mciSwarmLeg, error) {
	return e.dialMciMasqueLegWithDialer(ctx, id, epAddr, legID, nil, e.mciNetMTU(), nil)
}

func selectBetterMasqueLeg(a, b *mciSwarmLeg) (winner, loser *mciSwarmLeg) {
	if a == nil {
		return b, nil
	}
	if b == nil {
		return a, nil
	}
	aBps := a.lastSpeedBps.Load()
	bBps := b.lastSpeedBps.Load()
	if bBps > aBps*115/100 {
		return b, a
	}
	if aBps > bBps*115/100 {
		return a, b
	}
	aRtt := a.probeLatencyMs.Load()
	bRtt := b.probeLatencyMs.Load()
	if bRtt > 0 && (aRtt <= 0 || bRtt < aRtt) {
		return b, a
	}
	return a, b
}

func (e *Engine) dialMciMasqueAutoLeg(ctx context.Context, id *mciMasqueIdentity, epAddr, legID string, plan aetherExecutionPlan) (*mciSwarmLeg, error) {
	if plan.PreferH3 && !plan.PreferH2 {
		return e.dialMciMasqueH3Leg(ctx, id, epAddr, legID)
	}
	if plan.PreferH2 && !plan.PreferH3 {
		return e.dialMciMasqueLeg(ctx, id, epAddr, legID)
	}

	raceCtx, cancel := context.WithCancel(ctx)
	resCh := make(chan *mciSwarmLeg, 2)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer func() { _ = recover() }()
		defer wg.Done()
		leg, err := e.dialMciMasqueH3Leg(raceCtx, id, epAddr, legID+"-h3")
		if err == nil && leg != nil {
			resCh <- leg
		}
	}()
	go func() {
		defer func() { _ = recover() }()
		defer wg.Done()
		leg, err := e.dialMciMasqueLeg(raceCtx, id, epAddr, legID+"-h2")
		if err == nil && leg != nil {
			resCh <- leg
		}
	}()
	go func() {
		defer func() { _ = recover() }()
		wg.Wait()
		close(resCh)
	}()

	drainAndCancel := func() {
		cancel()
		go func() {
			defer func() { _ = recover() }()
			for extra := range resCh {
				if extra != nil {
					extra.closeNow()
				}
			}
		}()
	}

	select {
	case first, ok := <-resCh:
		if !ok || first == nil {
			cancel()
			return nil, errors.New("masque h3/h2 race failed (no verified data path)")
		}
		// Briefly allow the sibling (H2 or H3) to finish its real-data test (~900ms) so
		// if both work we choose the protocol carrying faster real bidirectional traffic.
		graceTimer := time.NewTimer(900 * time.Millisecond)
		defer graceTimer.Stop()
		var second *mciSwarmLeg
		select {
		case s, ok2 := <-resCh:
			if ok2 {
				second = s
			}
		case <-graceTimer.C:
		case <-ctx.Done():
		}
		drainAndCancel()
		if second != nil {
			winner, loser := selectBetterMasqueLeg(first, second)
			if loser != nil {
				loser.closeNow()
			}
			return winner, nil
		}
		return first, nil
	case <-ctx.Done():
		drainAndCancel()
		return nil, ctx.Err()
	}
}

func (e *Engine) dialMciMasqueH3Leg(ctx context.Context, id *mciMasqueIdentity, epAddr, legID string) (*mciSwarmLeg, error) {
	if id == nil {
		return nil, errors.New("nil masque identity")
	}
	localAddr := id.localIPv4
	if !localAddr.IsValid() {
		localAddr = netip.MustParseAddr("172.16.0.2")
	}
	mtu := e.mciNetMTU()

	targetEp := normalizeAetherCustomMaskEndpoint(epAddr)
	if targetEp == "" {
		targetEp = normalizeAetherMaskEndpoint(epAddr)
	}
	rAddr, rErr := net.ResolveUDPAddr("udp", targetEp)
	if rErr != nil {
		return nil, rErr
	}
	udpNet := "udp4"
	if rAddr.IP != nil && rAddr.IP.To4() == nil {
		udpNet = "udp6"
	}
	var udpConn net.PacketConn
	handshakeVia := normalizeAetherHandshakeVia(e.profile.AetherHandshakeVia)
	if handshakeVia != "" && strings.Contains(handshakeVia, ":") {
		if viaConn, vErr := dialAetherHandshakeViaSocks5Udp(ctx, handshakeVia); vErr == nil {
			udpConn = viaConn
		}
	}
	if udpConn == nil {
		rawUdp, uErr := net.ListenUDP(udpNet, nil)
		if uErr != nil {
			return nil, uErr
		}
		_ = rawUdp.SetReadBuffer(512 * 1024)
		_ = rawUdp.SetWriteBuffer(512 * 1024)
		udpConn = rawUdp
	}

	// Aether v2.5.0 H3 opener: RFC 8445 ICE STUN Binding Request + QUIC v2 bait + compact mimicry
	switch normalizeAetherH3Opener(e.profile.AetherH3Opener) {
	case "off":
		// Skip pre-handshake openers when explicitly disabled.
	case "stun":
		_, _ = udpConn.WriteTo(buildAetherRfc8445StunBindingRequest(), rAddr)
	case "quic-v2":
		_, _ = udpConn.WriteTo(buildAetherQuicV2BaitDecoy(1200), rAddr)
	default:
		_, _ = udpConn.WriteTo(buildAetherRfc8445StunBindingRequest(), rAddr)
		_, _ = udpConn.WriteTo(buildAetherQuicV2BaitDecoy(1200), rAddr)
		for _, mPkt := range buildAetherNoizeMimicryPackets() {
			_, _ = udpConn.WriteTo(mPkt, rAddr)
		}
	}

	sniCands, isCustomSni := resolveAetherMasqueSniCandidatesWithDeep(e.profile.MasqueSni, e.profile.Sni, e.profile.MasqueDeepSni)
	if len(sniCands) > 1 {
		sniCands = prependWorkingMasqueSnis(sniCands)
	}
	startIdx := 0
	baseH3Tls := &tls.Config{
		Certificates:       []tls.Certificate{id.clientCert},
		ServerName:         sniCands[startIdx],
		NextProtos:         []string{"h3"},
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			return verifyMasquePeerSpki(rawCerts, id.serverPub)
		},
	}

	qtr := &quic.Transport{
		Conn:               udpConn,
		ConnectionIDLength: 16,
	}
	quicConf := &quic.Config{
		EnableDatagrams: true,
		MaxIdleTimeout:  30 * time.Second,
		KeepAlivePeriod: 15 * time.Second,
	}
	maxH3Tries := len(sniCands)
	if !isCustomSni && maxH3Tries > 4 {
		maxH3Tries = 4
	}
	var qConn *quic.Conn
	var qErr error
	for tryIdx := 0; tryIdx < maxH3Tries; tryIdx++ {
		if ctx.Err() != nil {
			break
		}
		candSni := sniCands[(startIdx+tryIdx)%len(sniCands)]
		tlsCfg := baseH3Tls.Clone()
		tlsCfg.ServerName = candSni
		qConn, qErr = qtr.Dial(ctx, rAddr, tlsCfg, quicConf)
		if qErr == nil {
			recordMasqueWorkingSni(candSni)
			break
		}
	}
	if qErr != nil {
		_ = qtr.Close()
		_ = udpConn.Close()
		return nil, qErr
	}

	h3Tr := &http3.Transport{
		EnableDatagrams:    true,
		DisableCompression: true,
		AdditionalSettings: map[uint64]uint64{0x276: 1},
	}
	h3Conn := h3Tr.NewClientConn(qConn)

	select {
	case <-h3Conn.ReceivedSettings():
	case <-h3Conn.Context().Done():
		_ = qConn.CloseWithError(0, "settings failed")
		_ = qtr.Close()
		_ = udpConn.Close()
		return nil, errors.New("masque h3 closed before settings")
	case <-ctx.Done():
		_ = qConn.CloseWithError(0, "timeout")
		_ = qtr.Close()
		_ = udpConn.Close()
		return nil, ctx.Err()
	}
	if st := h3Conn.Settings(); st != nil && !st.EnableDatagrams {
		_ = qConn.CloseWithError(0, "datagrams disabled")
		_ = qtr.Close()
		_ = udpConn.Close()
		return nil, errors.New("masque h3 server did not enable datagrams")
	}

	streamCtx, streamCancel := context.WithCancel(context.Background())
	rstr, sErr := h3Conn.OpenRequestStream(streamCtx)
	if sErr != nil {
		streamCancel()
		_ = qConn.CloseWithError(0, "stream open fail")
		_ = qtr.Close()
		_ = udpConn.Close()
		return nil, sErr
	}

	u, _ := url.Parse("https://cloudflareaccess.com/")
	req := &http.Request{
		Method: http.MethodConnect,
		Proto:  "cf-connect-ip",
		Host:   "cloudflareaccess.com",
		URL:    u,
		Header: http.Header{
			"Capsule-Protocol": []string{"?1"},
			"User-Agent":       []string{""},
		},
	}
	if hErr := rstr.SendRequestHeader(req); hErr != nil {
		streamCancel()
		_ = rstr.Close()
		_ = qConn.CloseWithError(0, "header fail")
		_ = qtr.Close()
		_ = udpConn.Close()
		return nil, hErr
	}
	rsp, rspErr := rstr.ReadResponse()
	if rspErr != nil || rsp == nil || rsp.StatusCode < 200 || rsp.StatusCode >= 300 {
		streamCancel()
		_ = rstr.Close()
		_ = qConn.CloseWithError(0, "connect rejected")
		_ = qtr.Close()
		_ = udpConn.Close()
		if rspErr != nil {
			return nil, rspErr
		}
		if rsp != nil {
			return nil, fmt.Errorf("masque h3 connect status %d", rsp.StatusCode)
		}
		return nil, errors.New("nil masque h3 response")
	}

	tunAddrs := []netip.Addr{localAddr}
	if normalizeAetherNat64Country(e.profile.AetherNat64Country) != "off" && id.localIPv6.IsValid() {
		tunAddrs = append(tunAddrs, id.localIPv6)
	}
	tunDev, tnet, tunErr := netstack.CreateNetTUN(
		tunAddrs,
		[]netip.Addr{netip.MustParseAddr("1.1.1.1")},
		mtu,
	)
	if tunErr != nil {
		streamCancel()
		_ = rstr.Close()
		_ = qConn.CloseWithError(0, "tun fail")
		_ = qtr.Close()
		_ = udpConn.Close()
		return nil, tunErr
	}

	sessClosed := make(chan struct{})
	var closeOnce sync.Once
	closeSession := func() {
		closeOnce.Do(func() {
			close(sessClosed)
			streamCancel()
			_ = rstr.Close()
			_ = qConn.CloseWithError(0, "closed")
			_ = qtr.Close()
			_ = udpConn.Close()
			_ = tunDev.Close()
		})
	}

	go func() {
		defer func() { _ = recover() }()
		select {
		case <-e.stopCh:
			closeSession()
		case <-sessClosed:
		}
	}()

	// TX: Read packets from gVisor netstack -> prepend Context ID 0x00 -> SendDatagram
	go func() {
		defer func() {
			_ = recover()
			closeSession()
		}()
		pktBuf := make([]byte, mtu+128)
		bufs := [][]byte{pktBuf}
		sizes := make([]int, 1)
		for {
			n, rErr := tunDev.Read(bufs, sizes, 0)
			if rErr != nil {
				return
			}
			if n > 0 && sizes[0] > 0 {
				dgram := make([]byte, 1+sizes[0])
				dgram[0] = 0x00
				copy(dgram[1:], pktBuf[:sizes[0]])
				if dErr := rstr.SendDatagram(dgram); dErr != nil {
					return
				}
			}
		}
	}()

	// RX: ReceiveDatagram -> strip Context ID 0x00 -> Write IP packet into gVisor netstack
	go func() {
		defer func() {
			_ = recover()
			closeSession()
		}()
		inBufs := make([][]byte, 1)
		for {
			dgram, dErr := rstr.ReceiveDatagram(streamCtx)
			if dErr != nil {
				return
			}
			if ipPkt, ok := stripMciDatagramContext(dgram); ok {
				inBufs[0] = ipPkt
				if _, wErr := tunDev.Write(inBufs, 0); wErr != nil {
					return
				}
			}
		}
	}()

	var spdBps, rttMs int64
	if !e.isAetherFastConnect() {
		probeCtx, probeCancel := context.WithTimeout(ctx, 4500*time.Millisecond)
		var pErr error
		spdBps, rttMs, pErr = probeMciMasqueRealData(probeCtx, tnet)
		probeCancel()
		if pErr != nil {
			closeSession()
			return nil, pErr
		}
		if spdBps <= 0 {
			closeSession()
			return nil, errors.New("aether h3 leg passed zero payload data")
		}
	}

	leg := &mciSwarmLeg{
		id:          legID,
		kind:        "masque",
		subProto:    "h3",
		ep:          rAddr.String(),
		net:         tnet,
		masqueClose: closeSession,
		createdAt:   time.Now(),
	}
	leg.lastSpeedBps.Store(spdBps)
	leg.probeLatencyMs.Store(rttMs)
	leg.touchHealthy()
	recordMasqueWorkingGateway("h3", rAddr.String())
	return leg, nil
}

func (e *Engine) dialMciMasqueLegWithDialer(
	ctx context.Context,
	id *mciMasqueIdentity,
	epAddr string,
	legID string,
	customDialFn func(ctx context.Context, network, addr string) (net.Conn, error),
	mtuOverride int,
	extraClose func(),
) (*mciSwarmLeg, error) {
	if id == nil {
		return nil, errors.New("nil masque identity")
	}
	localAddr := id.localIPv4
	if !localAddr.IsValid() {
		localAddr = netip.MustParseAddr("172.16.0.2")
	}
	if mtuOverride <= 0 {
		mtuOverride = e.mciNetMTU()
	}

	tunAddrs := []netip.Addr{localAddr}
	if normalizeAetherNat64Country(e.profile.AetherNat64Country) != "off" && id.localIPv6.IsValid() {
		tunAddrs = append(tunAddrs, id.localIPv6)
	}
	tunDev, tnet, err := netstack.CreateNetTUN(
		tunAddrs,
		[]netip.Addr{netip.MustParseAddr("1.1.1.1")},
		mtuOverride,
	)
	if err != nil {
		return nil, err
	}

	var sniCands []string
	var isCustomSni bool
	startIdx := 0
	if customDialFn != nil {
		// Upstream proxy or outer MASQUE already exits Iran: never pollute Cloudflare MASQUE TLS
		// with upstream V2Ray node SNIs or .ir anti-DPI whitelist domains.
		seenSni := make(map[string]bool, 6)
		addCleanSni := func(s string) {
			clean := strings.TrimSpace(s)
			if clean == "" {
				return
			}
			lk := strings.ToLower(clean)
			if !seenSni[lk] {
				seenSni[lk] = true
				sniCands = append(sniCands, clean)
			}
		}
		if strings.TrimSpace(e.profile.MasqueSni) != "" {
			explicitCands, _ := resolveAetherMasqueSniCandidatesWithDeep(e.profile.MasqueSni, "", false)
			for _, cs := range explicitCands {
				addCleanSni(cs)
			}
			isCustomSni = true
		}
		if !isCustomSni {
			addCleanSni(fallbackMasqueSni) // consumer-masque.cloudflareclient.com
			addCleanSni(defaultMasqueSni)  // www.cloudflare.com
			addCleanSni("cloudflareaccess.com")
			addCleanSni("zero-trust-client.cloudflareclient.com")
		}
	} else {
		sniCands, isCustomSni = resolveAetherMasqueSniCandidatesWithDeep(e.profile.MasqueSni, e.profile.Sni, e.profile.MasqueDeepSni)
		if len(sniCands) > 1 {
			sniCands = prependWorkingMasqueSnis(sniCands)
		}
	}
	primarySni := sniCands[startIdx]
	baseTlsCfg := &tls.Config{
		Certificates:       []tls.Certificate{id.clientCert},
		ServerName:         primarySni,
		NextProtos:         []string{"h2", "http/1.1"},
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			return verifyMasquePeerSpki(rawCerts, id.serverPub)
		},
	}

	dialSingleTLS := func(dCtx context.Context, sni string, splitFrag bool) (net.Conn, net.Conn, error) {
		var rawConn net.Conn
		var dErr error
		if customDialFn != nil {
			rawConn, dErr = customDialFn(dCtx, "tcp", epAddr)
		} else {
			rawDialer := &net.Dialer{Timeout: 2800 * time.Millisecond}
			rawConn, dErr = rawDialer.DialContext(dCtx, "tcp", epAddr)
		}
		if dErr != nil {
			return nil, nil, dErr
		}
		if tc, ok := rawConn.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
			_ = tc.SetKeepAlive(true)
			_ = tc.SetKeepAlivePeriod(15 * time.Second)
			_ = tc.SetReadBuffer(512 * 1024)
			_ = tc.SetWriteBuffer(512 * 1024)
		}
		var baseConn net.Conn = rawConn
		if splitFrag && customDialFn == nil {
			baseConn = &mciFragmentingConn{
				Conn:           rawConn,
				fragMin:        32,
				fragMax:        64,
				maxFragWrites:  1,
				fragLimitBytes: 256,
				noDelay:        true,
			}
		}
		cfg := baseTlsCfg.Clone()
		cfg.ServerName = sni
		tConn := tls.Client(baseConn, cfg)
		if hErr := tConn.HandshakeContext(dCtx); hErr != nil {
			_ = rawConn.Close()
			return nil, nil, hErr
		}
		return tConn, rawConn, nil
	}

	var rawMu sync.Mutex
	var activeRaw net.Conn
	tr := &http2.Transport{
		DisableCompression: true,
		ReadIdleTimeout:    15 * time.Second,
		PingTimeout:        10 * time.Second,
		MaxHeaderListSize:  65536,
		DialTLSContext: func(dCtx context.Context, _ string, _ string, _ *tls.Config) (net.Conn, error) {
			maxTries := len(sniCands)
			if customDialFn != nil && maxTries > 4 {
				maxTries = 4
			} else if !isCustomSni && maxTries > 6 {
				maxTries = 6
			}
			var tConn, rawConn net.Conn
			var err error
			for tryIdx := 0; tryIdx < maxTries; tryIdx++ {
				if dCtx.Err() != nil {
					break
				}
				candSni := sniCands[(startIdx+tryIdx)%len(sniCands)]
				useFrag := customDialFn == nil && tryIdx > 0
				tConn, rawConn, err = dialSingleTLS(dCtx, candSni, useFrag)
				if err == nil {
					recordMasqueWorkingSni(candSni)
					break
				}
			}
			if err != nil && customDialFn == nil && dCtx.Err() == nil {
				tConn, rawConn, err = dialSingleTLS(dCtx, primarySni, true)
			}
			if err != nil {
				return nil, err
			}
			rawMu.Lock()
			activeRaw = rawConn
			rawMu.Unlock()
			return tConn, nil
		},
	}

	pipe := newMciCapsulePipe()
	streamCtx, streamCancel := context.WithCancel(context.Background())
	req, reqErr := http.NewRequestWithContext(streamCtx, http.MethodConnect, "https://cloudflareaccess.com", pipe)
	if reqErr != nil {
		streamCancel()
		_ = pipe.Close()
		_ = tunDev.Close()
		return nil, reqErr
	}
	req.Host = "cloudflareaccess.com:443"
	req.ContentLength = -1
	req.Header = http.Header{
		"Cf-Connect-Proto": []string{"cf-connect-ip"},
		"Pq-Enabled":       []string{"false"},
		"User-Agent":       []string{""},
	}

	handshakeDone := make(chan struct{})
	go func() {
		defer func() { _ = recover() }()
		select {
		case <-ctx.Done():
			streamCancel()
		case <-e.stopCh:
			streamCancel()
		case <-handshakeDone:
		}
	}()

	h2Client := &http.Client{Transport: tr}
	rsp, doErr := h2Client.Do(req)
	close(handshakeDone)

	if doErr != nil || rsp == nil {
		streamCancel()
		_ = pipe.Close()
		rawMu.Lock()
		rc := activeRaw
		rawMu.Unlock()
		if rc != nil {
			_ = rc.Close()
		}
		tr.CloseIdleConnections()
		_ = tunDev.Close()
		if doErr == nil {
			return nil, errors.New("nil masque h2 response")
		}
		return nil, doErr
	}
	if rsp.StatusCode < 200 || rsp.StatusCode >= 300 {
		_ = rsp.Body.Close()
		streamCancel()
		_ = pipe.Close()
		rawMu.Lock()
		rc := activeRaw
		rawMu.Unlock()
		if rc != nil {
			_ = rc.Close()
		}
		tr.CloseIdleConnections()
		_ = tunDev.Close()
		return nil, fmt.Errorf("masque connect status %d", rsp.StatusCode)
	}

	sessClosed := make(chan struct{})
	var closeOnce sync.Once
	closeSession := func() {
		closeOnce.Do(func() {
			close(sessClosed)
			streamCancel()
			_ = pipe.Close()
			_ = rsp.Body.Close()
			rawMu.Lock()
			rc := activeRaw
			rawMu.Unlock()
			if rc != nil {
				_ = rc.Close()
			}
			tr.CloseIdleConnections()
			_ = tunDev.Close()
			if extraClose != nil {
				extraClose()
			}
		})
	}

	go func() {
		defer func() { _ = recover() }()
		select {
		case <-e.stopCh:
			closeSession()
		case <-sessClosed:
		}
	}()

	// Coalescing TX pipeline: reader pulls packets from tunDev, batcher combines up to 32KB per H2 frame.
	outCh := make(chan []byte, 256)
	go func() {
		defer func() {
			_ = recover()
			close(outCh)
			closeSession()
		}()
		pktBuf := make([]byte, mtuOverride+128)
		bufs := [][]byte{pktBuf}
		sizes := make([]int, 1)
		for {
			n, rErr := tunDev.Read(bufs, sizes, 0)
			if rErr != nil {
				return
			}
			if n > 0 && sizes[0] > 0 {
				cp := append([]byte(nil), pktBuf[:sizes[0]]...)
				select {
				case outCh <- cp:
				case <-sessClosed:
					return
				}
			}
		}
	}()

	go func() {
		defer func() {
			_ = recover()
			closeSession()
		}()
		batch := make([]byte, 0, masqueSendBatchSz)
		for {
			pkt, ok := <-outCh
			if !ok {
				return
			}
			batch = appendMciDatagramCapsule(batch[:0], pkt)
			for len(batch) < masqueSendBatchSz {
				select {
				case nextPkt, more := <-outCh:
					if !more {
						_, _ = pipe.Write(batch)
						return
					}
					batch = appendMciDatagramCapsule(batch, nextPkt)
				default:
					goto flushBatch
				}
			}
		flushBatch:
			if _, wErr := pipe.Write(batch); wErr != nil {
				return
			}
		}
	}()

	go func() {
		defer func() {
			_ = recover()
			closeSession()
		}()
		recvBuf := make([]byte, 0, 65536)
		tmp := make([]byte, 32768)
		inBufs := make([][]byte, 1)
		for {
			for {
				capType, payload, consumed, ok, pErr := parseMciCapsule(recvBuf)
				if pErr != nil {
					return
				}
				if !ok {
					break
				}
				if capType == 0 {
					if ipPkt, valid := stripMciDatagramContext(payload); valid {
						inBufs[0] = ipPkt
						if _, wErr := tunDev.Write(inBufs, 0); wErr != nil {
							return
						}
					}
				}
				rem := len(recvBuf) - consumed
				copy(recvBuf[:rem], recvBuf[consumed:])
				recvBuf = recvBuf[:rem]
			}
			rn, rErr := rsp.Body.Read(tmp)
			if rn > 0 {
				if len(recvBuf)+rn > 256*1024 {
					recvBuf = recvBuf[:0]
				}
				recvBuf = append(recvBuf, tmp[:rn]...)
			}
			if rErr != nil {
				return
			}
		}
	}()

	var spdBps, rttMs int64
	if !e.isAetherFastConnect() {
		probeTimeout := 5500 * time.Millisecond
		if customDialFn != nil {
			probeTimeout = 6000 * time.Millisecond
		}
		probeCtx, probeCancel := context.WithTimeout(ctx, probeTimeout)
		var pErr error
		spdBps, rttMs, pErr = probeMciMasqueRealData(probeCtx, tnet)
		probeCancel()
		if pErr != nil {
			closeSession()
			return nil, pErr
		}
		if spdBps <= 0 {
			closeSession()
			return nil, errors.New("aether h2 leg passed zero payload data")
		}
	}

	leg := &mciSwarmLeg{
		id:          legID,
		kind:        "masque",
		subProto:    "h2",
		ep:          epAddr,
		net:         tnet,
		masqueClose: closeSession,
		createdAt:   time.Now(),
	}
	leg.lastSpeedBps.Store(spdBps)
	leg.probeLatencyMs.Store(rttMs)
	leg.touchHealthy()
	recordMasqueWorkingGateway("h2", epAddr)
	return leg, nil
}

func (e *Engine) buildAetherMaskDialList(id *mciMasqueIdentity, savedEp string) []string {
	spec := parseStrictAetherCustomSpec(e.profile)
	if spec.Enabled && spec.IP != "" {
		if spec.Port > 0 {
			return []string{net.JoinHostPort(spec.IP, strconv.Itoa(spec.Port))}
		}
		return []string{
			net.JoinHostPort(spec.IP, "443"),
			net.JoinHostPort(spec.IP, "8443"),
		}
	}

	var prefs []string
	if ep := normalizeAetherMaskEndpoint(strings.Split(e.profile.Endpoint, "->")[0]); ep != "" {
		prefs = append(prefs, ep)
	}
	if sep := normalizeAetherMaskEndpoint(strings.Split(savedEp, "->")[0]); sep != "" {
		prefs = append(prefs, sep)
	}
	// Aether v2.5.0: prepend last 8 verified working gateways matching the selected transport.
	trMode := strings.ToLower(strings.TrimSpace(e.profile.AetherTransport))
	prefs = append(prefs, getRememberedMasqueGateways(trMode != "h3", trMode != "h2")...)
	orderedMasqueEps := buildMciMasqueCandidateList("", prefs...)
	idLen := 0
	if id != nil {
		idLen = len(id.endpoints) + len(id.ipv6Endpoints)
	}
	seenM := make(map[string]bool, len(orderedMasqueEps)+idLen+len(mciMasqueIPv6Subnets)*2)

	v4Pool := make([]string, 0, len(orderedMasqueEps)+idLen)
	v6Pool := make([]string, 0, len(mciMasqueIPv6Subnets)*2+4)
	addCandidate := func(ep string) {
		if ep == "" || seenM[ep] {
			return
		}
		seenM[ep] = true
		if isIPv6MaskEndpoint(ep) {
			v6Pool = append(v6Pool, ep)
		} else {
			v4Pool = append(v4Pool, ep)
		}
	}

	for _, ep := range orderedMasqueEps {
		addCandidate(ep)
	}
	if id != nil {
		for _, ep := range id.endpoints {
			addCandidate(ep)
		}
		for _, ep6 := range id.ipv6Endpoints {
			addCandidate(ep6)
		}
	}
	for _, h6 := range mciMasqueIPv6Subnets {
		addCandidate(net.JoinHostPort(h6, "443"))
		addCandidate(net.JoinHostPort(h6, "8443"))
	}

	ipMode := normalizeWarpScanIPMode(e.profile.WarpIPMode)
	allowV4 := ipMode != "ipv6"
	allowV6 := ipMode != "ipv4"
	if !allowV4 {
		v4Pool = nil
	}
	if !allowV6 {
		v6Pool = nil
	}

	// Strictly respect IPv4-only / IPv6-only mode; in dual-stack ("all") prioritize fastest
	// IPv4 endpoints first (full initial batch of 6), then interleave IPv6 candidates.
	dialList := make([]string, 0, len(v4Pool)+len(v6Pool))
	if !allowV4 {
		dialList = append(dialList, v6Pool...)
	} else if !allowV6 {
		dialList = append(dialList, v4Pool...)
	} else {
		i4, i6 := 0, 0
		for k := 0; k < 6 && i4 < len(v4Pool); k++ {
			dialList = append(dialList, v4Pool[i4])
			i4++
		}
		for i4 < len(v4Pool) || i6 < len(v6Pool) {
			for k := 0; k < 4 && i4 < len(v4Pool); k++ {
				dialList = append(dialList, v4Pool[i4])
				i4++
			}
			if i6 < len(v6Pool) {
				dialList = append(dialList, v6Pool[i6])
				i6++
			} else if i4 < len(v4Pool) {
				dialList = append(dialList, v4Pool[i4])
				i4++
			}
		}
	}
	if spec.Enabled && spec.Port > 0 {
		return rewriteEndpointsWithPort(dialList, spec.Port)
	}
	return dialList
}

// startMciWarpSession races diversified Cloudflare MASQUE H2 & WireGuard UDP endpoints concurrently
// from t=0 (supporting all 6 aether_proto modes and all 3 aether_transport modes) with zero Psiphon coupling.
func (e *Engine) startMciWarpSession(
	deadline time.Time,
	privHex string,
	peerHex string,
	localAddr netip.Addr,
	reservedBytes [3]byte,
	baseJunk int,
	savedEp string,
	baseCandidates []string,
) {
	_ = baseJunk
	plan := resolveAetherPlan(e.profile.Regime, e.profile.AetherProto, e.profile.AetherTransport)
	spec := parseStrictAetherCustomSpec(e.profile)

	var wgCandidates []string
	if spec.Enabled && spec.IP != "" {
		if spec.Port > 0 {
			wgCandidates = []string{net.JoinHostPort(spec.IP, strconv.Itoa(spec.Port))}
			// Keep both MASQUE and WireGuard eligible in auto mode on custom IP+Port so
			// non-standard MASQUE proxy ports and custom WARP UDP ports both work cleanly.
		} else {
			wgCandidates = e.buildAetherUdpCandidates(savedEp)
		}
	} else {
		seen := make(map[string]bool, len(baseCandidates)+len(mciWarpExtraEndpoints)+len(defaultWarpFallbackEndpoints)+len(mciWarpIPv6Endpoints))
		wgV4Pool := make([]string, 0, len(baseCandidates)+len(mciWarpExtraEndpoints)+len(defaultWarpFallbackEndpoints))
		wgV6Pool := make([]string, 0, len(mciWarpIPv6Endpoints)+4)
		addWg := func(raw string) {
			trimmed := strings.TrimSpace(raw)
			if trimmed == "" || strings.Contains(trimmed, "->") {
				return
			}
			if _, p, err := net.SplitHostPort(trimmed); err == nil {
				if p == "443" || p == "8443" || p == "4443" || p == "8095" {
					return
				}
			}
			nep := normalizeAetherUdpEndpoint(trimmed)
			if nep != "" && !seen[nep] {
				seen[nep] = true
				if isIPv6MaskEndpoint(nep) {
					wgV6Pool = append(wgV6Pool, nep)
				} else {
					wgV4Pool = append(wgV4Pool, nep)
				}
			}
		}
		addWg(e.profile.Endpoint)
		addWg(savedEp)
		for _, c := range baseCandidates {
			addWg(c)
		}
		for _, ex := range mciWarpExtraEndpoints {
			addWg(ex)
		}
		for _, def := range defaultWarpFallbackEndpoints {
			addWg(def)
		}
		for _, ep6 := range mciWarpIPv6Endpoints {
			addWg(ep6)
		}

		ipMode := normalizeWarpScanIPMode(e.profile.WarpIPMode)
		allowWgV4 := ipMode != "ipv6"
		allowWgV6 := ipMode != "ipv4"
		if !allowWgV4 {
			wgV4Pool = nil
		}
		if !allowWgV6 {
			wgV6Pool = nil
		}
		wgCandidates = make([]string, 0, len(wgV4Pool)+len(wgV6Pool))
		if !allowWgV4 {
			wgCandidates = append(wgCandidates, wgV6Pool...)
		} else if !allowWgV6 {
			wgCandidates = append(wgCandidates, wgV4Pool...)
		} else {
			w4, w6 := 0, 0
			for w4 < len(wgV4Pool) || w6 < len(wgV6Pool) {
				for k := 0; k < 3 && w4 < len(wgV4Pool); k++ {
					wgCandidates = append(wgCandidates, wgV4Pool[w4])
					w4++
				}
				if w6 < len(wgV6Pool) {
					wgCandidates = append(wgCandidates, wgV6Pool[w6])
					w6++
				} else if w4 < len(wgV4Pool) {
					wgCandidates = append(wgCandidates, wgV4Pool[w4])
					w4++
				}
			}
		}
		if spec.Enabled && spec.Port > 0 {
			wgCandidates = rewriteEndpointsWithPort(wgCandidates, spec.Port)
			if plan.Proto == "auto" {
				if isMasquePortNumber(spec.Port) {
					plan.AllowWireGuard = false
				} else {
					plan.AllowMasque = false
				}
			}
		}
	}

	switch plan.Proto {
	case "warp-in-masque":
		e.activeTransport.Store("Aether Gool (WARP-in-MASQUE): تست همزمان ساب‌نت‌های کلودفلر...")
	case "warp-in-warp":
		e.activeTransport.Store("Aether Gool (WARP-in-WARP): برقراری تونل تو در تو...")
	case "masque-in-masque":
		e.activeTransport.Store("Aether Gool (MASQUE-in-MASQUE): برقراری دو لایه H2...")
	case "masque":
		if plan.PreferH3 && !plan.PreferH2 {
			e.activeTransport.Store("Aether MASQUE H3: تست همزمان ساب‌نت‌های تمیز کلودفلر...")
		} else if plan.PreferH2 && !plan.PreferH3 {
			e.activeTransport.Store("Aether MASQUE H2: تست همزمان ساب‌نت‌های تمیز کلودفلر...")
		} else {
			e.activeTransport.Store("Aether MASQUE H3/H2: تست همزمان ساب‌نت‌های کلودفلر...")
		}
	case "wireguard":
		e.activeTransport.Store("Aether WireGuard: اسکن همزمان پورت‌های تمیز UDP...")
	default:
		if plan.Transport == "h3" {
			e.activeTransport.Store("Aether (H3 QUIC-Mimicry): اسکن همزمان اندپوینت‌ها...")
		} else {
			e.activeTransport.Store("Aether: تست همزمان MASQUE H2/H3 و WireGuard روی ساب‌نت‌های کلودفلر...")
		}
	}

	masqueWinCh := make(chan *mciSwarmLeg, 1)
	masqueCtx, masqueCancel := context.WithCancel(context.Background())
	wgCtx, wgCancel := context.WithCancel(context.Background())
	go func() {
		defer func() { _ = recover() }()
		select {
		case <-e.stopCh:
			masqueCancel()
			wgCancel()
		case <-masqueCtx.Done():
			select {
			case <-e.stopCh:
				wgCancel()
			case <-wgCtx.Done():
			}
		}
	}()
	if !plan.AllowMasque {
		close(masqueWinCh)
	} else {
		go func() {
			defer func() { _ = recover() }()
			sent := false
			defer func() {
				if !sent {
					close(masqueWinCh)
				}
			}()
			mCtx, mCancel := context.WithTimeout(masqueCtx, 8*time.Second)
			id, err := e.getOrEnrollMciMasque(mCtx)
			mCancel()
			if err != nil || id == nil {
				return
			}
			dialList := e.buildAetherMaskDialList(id, savedEp)
			if len(dialList) == 0 {
				return
			}

			maxMasqueRounds := 0
			if spec.Enabled && spec.IP != "" {
				maxMasqueRounds = 4
			}
			for masqueRound := 0; e.running.Load() && masqueCtx.Err() == nil && time.Now().Before(deadline); masqueRound++ {
				if maxMasqueRounds > 0 && masqueRound >= maxMasqueRounds {
					return
				}
				if masqueRound > 0 {
					select {
					case <-masqueCtx.Done():
						return
					case <-e.stopCh:
						return
					case <-time.After(250 * time.Millisecond):
					}
				}
				for i := 0; i < len(dialList); i += 6 {
					if !e.running.Load() || masqueCtx.Err() != nil || !time.Now().Before(deadline) {
						break
					}
					end := i + 6
					if end > len(dialList) {
						end = len(dialList)
					}
					batch := dialList[i:end]
					bCtx, bCancel := context.WithTimeout(masqueCtx, 7500*time.Millisecond)
					gotCh := make(chan *mciSwarmLeg, len(batch))
					var bwg sync.WaitGroup
					for j, ep := range batch {
						bwg.Add(1)
						go func(epAddr string, slot int) {
							defer func() { _ = recover() }()
							defer bwg.Done()
							outerLeg, dErr := e.dialMciMasqueAutoLeg(bCtx, id, epAddr, fmt.Sprintf("masque-r%d-p%d-%d", masqueRound, i+slot, time.Now().UnixNano()), plan)
							if dErr != nil || outerLeg == nil {
								return
							}

							finalLeg := outerLeg
							if plan.UseGoolWGOverM {
								innerEp := "162.159.192.1:2408"
								if len(wgCandidates) > 0 {
									innerEp = wgCandidates[(i+slot)%len(wgCandidates)]
								}
								gCtx, gCancel := context.WithTimeout(bCtx, 5*time.Second)
								gLeg, gErr := e.dialGoolWgOverNetstack(
									gCtx,
									outerLeg.closeNow,
									outerLeg.net,
									epAddr,
									innerEp,
									privHex,
									peerHex,
									localAddr,
									reservedBytes,
									"wg",
								)
								gCancel()
								if gErr != nil || gLeg == nil {
									outerLeg.closeNow()
									return
								}
								finalLeg = gLeg
							} else if plan.UseMasqueInM {
								innerEp := dialList[(i+slot+1)%len(dialList)]
								gCtx, gCancel := context.WithTimeout(bCtx, 5*time.Second)
								inLeg, gErr := e.dialMciMasqueLegWithDialer(
									gCtx,
									id,
									innerEp,
									fmt.Sprintf("masque2-r%d-p%d-%d", masqueRound, i+slot, time.Now().UnixNano()),
									outerLeg.net.DialContext,
									aetherInnerGoolMasqueMTU,
									outerLeg.closeNow,
								)
								gCancel()
								if gErr != nil || inLeg == nil {
									outerLeg.closeNow()
									return
								}
								inLeg.ep = epAddr + " -> " + innerEp
								finalLeg = inLeg
							}

							select {
							case gotCh <- finalLeg:
							default:
								finalLeg.closeNow()
							}
						}(ep, j)
					}
					go func() {
						defer func() { _ = recover() }()
						bwg.Wait()
						close(gotCh)
					}()
					winner := <-gotCh
					bCancel()
					if winner != nil {
						go func() {
							defer func() { _ = recover() }()
							for extra := range gotCh {
								if extra != nil {
									extra.closeNow()
								}
							}
						}()
						select {
						case masqueWinCh <- winner:
							sent = true
						default:
							winner.closeNow()
						}
						return
					}
				}
			}
		}()
	}

	wgWinCh := make(chan *mciSwarmLeg, 1)
	if !plan.AllowWireGuard {
		close(wgWinCh)
	} else {
		go func() {
			defer func() { _ = recover() }()
			sent := false
			defer func() {
				if !sent {
					close(wgWinCh)
				}
			}()

			// Zero artificial sleep! Race WireGuard concurrently from t=0 on diverse UDP endpoints.
			maxWgRounds := 0
			if spec.Enabled && spec.IP != "" {
				maxWgRounds = 4
			}
			for wgRound := 0; e.running.Load() && wgCtx.Err() == nil && time.Now().Before(deadline); wgRound++ {
				if maxWgRounds > 0 && wgRound >= maxWgRounds {
					return
				}
				if wgRound > 0 {
					select {
					case <-wgCtx.Done():
						return
					case <-e.stopCh:
						return
					case <-time.After(300 * time.Millisecond):
					}
				}
				for i := 0; i < len(wgCandidates); i += 6 {
					if !e.running.Load() || wgCtx.Err() != nil || !time.Now().Before(deadline) {
						break
					}
					end := i + 6
					if end > len(wgCandidates) {
						end = len(wgCandidates)
					}
					batch := wgCandidates[i:end]
					bCtx, bCancel := context.WithTimeout(wgCtx, 3800*time.Millisecond)
					gotCh := make(chan *mciSwarmLeg, len(batch))
					var bwg sync.WaitGroup
					for j, ep := range batch {
						bwg.Add(1)
						go func(epAddr string, slot int) {
							defer func() { _ = recover() }()
							defer bwg.Done()
							w, bps, err := e.probeMciWarpEndpointWithSpeed(
								bCtx,
								epAddr,
								privHex,
								peerHex,
								localAddr,
								reservedBytes,
								plan.SendQuicDecoys,
								false,
							)
							if err != nil || w == nil {
								return
							}
							var finalLeg *mciSwarmLeg
							if plan.UseGoolWGOverW {
								innerEp := wgCandidates[(i+slot+1)%len(wgCandidates)]
								gCtx, gCancel := context.WithTimeout(bCtx, 5*time.Second)
								gLeg, gErr := e.dialGoolWgOverNetstack(
									gCtx,
									func() { w.dev.Close() },
									w.net,
									w.ep,
									innerEp,
									privHex,
									peerHex,
									localAddr,
									reservedBytes,
									"wg",
								)
								gCancel()
								if gErr != nil || gLeg == nil {
									w.dev.Close()
									return
								}
								finalLeg = gLeg
							} else {
								finalLeg = &mciSwarmLeg{
									id:        fmt.Sprintf("wg-r%d-p%d-%d", wgRound, i+slot, time.Now().UnixNano()),
									kind:      "wg",
									ep:        w.ep,
									dev:       w.dev,
									net:       w.net,
									createdAt: time.Now(),
								}
								if bps > 0 {
									finalLeg.lastSpeedBps.Store(bps)
								}
								finalLeg.touchHealthy()
							}
							select {
							case gotCh <- finalLeg:
							default:
								finalLeg.closeNow()
							}
						}(ep, j)
					}
					go func() {
						defer func() { _ = recover() }()
						bwg.Wait()
						close(gotCh)
					}()
					wLeg := <-gotCh
					bCancel()
					if wLeg != nil {
						go func() {
							defer func() { _ = recover() }()
							for extra := range gotCh {
								if extra != nil {
									extra.closeNow()
								}
							}
						}()
						select {
						case wgWinCh <- wLeg:
							sent = true
						default:
							wLeg.closeNow()
						}
						return
					}
				}
			}
		}()
	}

	masqueWon := false
	wgWon := false
	defer func() {
		if !masqueWon {
			masqueCancel()
		}
		if !wgWon {
			wgCancel()
		}
	}()

	var mWinCh <-chan *mciSwarmLeg = masqueWinCh
	var wWinCh <-chan *mciSwarmLeg = wgWinCh
	for e.running.Load() && time.Now().Before(deadline) {
		if mWinCh == nil && wWinCh == nil {
			break
		}
		remTimer := time.NewTimer(time.Until(deadline))
		select {
		case <-e.stopCh:
			remTimer.Stop()
			return
		case mLeg, ok := <-mWinCh:
			remTimer.Stop()
			if !ok {
				mWinCh = nil
				continue
			}
			if mLeg != nil {
				masqueWon = true
				wgWon = true
				e.addMciSwarmLeg(mLeg)
				if wWinCh != nil && !plan.UseGoolWGOverM && !plan.UseMasqueInM {
					go func() {
						defer func() { _ = recover() }()
						defer wgCancel()
						select {
						case extraWg, okW := <-wWinCh:
							if okW && extraWg != nil {
								e.addMciSwarmLeg(extraWg)
							}
						case <-time.After(5 * time.Second):
						case <-e.stopCh:
						}
					}()
				} else {
					wgCancel()
				}
				go e.mciSwarmSupervisor(privHex, peerHex, localAddr, reservedBytes, wgCandidates)
				return
			}
		case wLeg, ok := <-wWinCh:
			remTimer.Stop()
			if !ok {
				wWinCh = nil
				continue
			}
			if wLeg != nil {
				wgWon = true
				masqueWon = true
				e.addMciSwarmLeg(wLeg)
				if mWinCh != nil && !plan.UseGoolWGOverW {
					go func() {
						defer func() { _ = recover() }()
						defer masqueCancel()
						select {
						case extraMasque, ok2 := <-mWinCh:
							if ok2 && extraMasque != nil {
								e.addMciSwarmLeg(extraMasque)
							}
						case <-time.After(5 * time.Second):
						case <-e.stopCh:
						}
					}()
				} else {
					masqueCancel()
				}
				go e.mciSwarmSupervisor(privHex, peerHex, localAddr, reservedBytes, wgCandidates)
				return
			}
		case <-remTimer.C:
			mWinCh = nil
			wWinCh = nil
		}
	}

	if e.running.Load() {
		failMsg := fmt.Sprintf("اتصال Aether تا %d ثانیه برقرار نشد؛ لطفاً اینترنت یا حالت انتقال (H2/H3) را بررسی کرده و دوباره تلاش کنید.", e.timeoutSec)
		if spec.Enabled && (spec.IP != "" || spec.Port > 0 || spec.CustomSni != "") {
			parts := make([]string, 0, 3)
			if spec.IP != "" {
				parts = append(parts, "IP: "+spec.IP)
			}
			if spec.Port > 0 {
				parts = append(parts, fmt.Sprintf("Port: %d", spec.Port))
			}
			if spec.CustomSni != "" {
				parts = append(parts, "SNI: "+spec.CustomSni)
			}
			failMsg = fmt.Sprintf("اتصال Aether با تنظیم شخصی (%s) برقرار نشد؛ IP، پورت یا SNI واردشده پاسخ نداد.", strings.Join(parts, " · "))
		}
		e.markFailed(failMsg, "اتصال Aether ناموفق")
	}
}

func (e *Engine) probeLegHealth(leg *mciSwarmLeg, timeout time.Duration, deepSpeed bool) (int64, error) {
	ctx, cancel := e.contextWithStopTimeout(timeout)
	defer cancel()
	if err := probeMciHTTPData(ctx, leg.net); err != nil {
		return 0, err
	}
	if deepSpeed {
		return probeMciNetstackSpeed(ctx, leg.net, mciProbeTargetBytes, mciMinSustainedBps)
	}
	return leg.lastSpeedBps.Load(), nil
}

func shouldSkipActiveProbe(leg *mciSwarmLeg, isStallWakeup bool, nowNano int64) bool {
	if leg == nil || isStallWakeup || leg.retired.Load() {
		return false
	}
	if nowNano < leg.penaltyUntilNano.Load() {
		return false
	}
	if leg.activeConns.Load() <= 0 {
		return false
	}
	lastHealthy := leg.lastHealthyNano.Load()
	return lastHealthy > 0 && (nowNano-lastHealthy) < int64(14*time.Second)
}

func selectDistinctMciMasqueCandidates(endpoints []string, usedLegs []*mciSwarmLeg, maxWanted int) []string {
	if maxWanted <= 0 || len(endpoints) == 0 {
		return nil
	}
	usedEps := make(map[string]bool, len(usedLegs))
	usedHosts := make(map[string]bool, len(usedLegs))
	for _, l := range usedLegs {
		if l == nil || l.retired.Load() || l.kind != "masque" || l.ep == "" {
			continue
		}
		usedEps[l.ep] = true
		if h, _, err := net.SplitHostPort(l.ep); err == nil && h != "" {
			usedHosts[h] = true
		}
	}

	out := make([]string, 0, maxWanted)
	pickedEps := make(map[string]bool, maxWanted)
	pickedHosts := make(map[string]bool, maxWanted)

	for _, ep := range endpoints {
		if len(out) >= maxWanted {
			break
		}
		if usedEps[ep] || pickedEps[ep] {
			continue
		}
		h, _, _ := net.SplitHostPort(ep)
		if h != "" && (usedHosts[h] || pickedHosts[h]) {
			continue
		}
		out = append(out, ep)
		pickedEps[ep] = true
		if h != "" {
			pickedHosts[h] = true
		}
	}

	for _, ep := range endpoints {
		if len(out) >= maxWanted {
			break
		}
		if usedEps[ep] || pickedEps[ep] {
			continue
		}
		out = append(out, ep)
		pickedEps[ep] = true
	}
	return out
}

func (e *Engine) mciSwarmSupervisor(
	privHex string,
	peerHex string,
	localAddr netip.Addr,
	reservedBytes [3]byte,
	candidates []string,
) {
	defer func() { _ = recover() }()

	plan := resolveAetherPlan(e.profile.Regime, e.profile.AetherProto, e.profile.AetherTransport)
	spec := parseStrictAetherCustomSpec(e.profile)
	// Single nested Gool channels skip raw MASQUE warmup unless base proto is MASQUE
	allowMasquePool := plan.AllowMasque && !plan.UseGoolWGOverM && !plan.UseMasqueInM
	targetMasqueLegs := 3
	if spec.Enabled && spec.IP != "" {
		targetMasqueLegs = 1
	} else if plan.Regime == "extreme" || plan.Regime == "blackout" {
		targetMasqueLegs = 4
	}
	masqueCursor := 1
	ensureMasqueCapacity := func() {
		if !allowMasquePool || !e.running.Load() {
			return
		}
		legs := e.snapshotMciLegs()
		masqueCnt := 0
		for _, l := range legs {
			if l.kind == "masque" && !l.retired.Load() && l.isHealthyNow() {
				masqueCnt++
			}
		}
		needed := targetMasqueLegs - masqueCnt
		if needed <= 0 {
			return
		}
		idCtx, idCancel := e.contextWithStopTimeout(5 * time.Second)
		id, err := e.getOrEnrollMciMasque(idCtx)
		idCancel()
		if err != nil || id == nil {
			return
		}
		masquePool := e.buildAetherMaskDialList(id, e.profile.SavedWarpEndpoint)
		if len(masquePool) == 0 {
			masquePool = id.endpoints
		}
		if len(masquePool) == 0 {
			return
		}
		picks := selectDistinctMciMasqueCandidates(masquePool, legs, needed+2)
		added := 0
		for _, ep := range picks {
			if !e.running.Load() || added >= needed {
				break
			}
			dCtx, dCancel := e.contextWithStopTimeout(8500 * time.Millisecond)
			leg, dErr := e.dialMciMasqueAutoLeg(dCtx, id, ep, fmt.Sprintf("masque-ch-%d", time.Now().UnixNano()), plan)
			dCancel()
			if dErr == nil && leg != nil {
				e.addMciSwarmLeg(leg)
				added++
			}
		}
	}

	warmupDelay := 3 * time.Second
	if e.isChildUpstream {
		warmupDelay = 250 * time.Millisecond
	}
	select {
	case <-e.stopCh:
		return
	case <-time.After(warmupDelay):
	}
	ensureMasqueCapacity()

	ticker := time.NewTicker(14 * time.Second)
	defer ticker.Stop()

	candCursor := 0
	for firstAudit := true; e.running.Load(); firstAudit = false {
		isStallWakeup := false
		if !firstAudit {
			select {
			case <-e.stopCh:
				return
			case <-e.mciStallSig:
				isStallWakeup = true
			case <-ticker.C:
				ensureMasqueCapacity()
			}
		}
		if !e.running.Load() {
			return
		}

		legs := e.snapshotMciLegs()
		healthyCount := 0
		nowNano := time.Now().UnixNano()
		for _, leg := range legs {
			if leg.retired.Load() {
				continue
			}
			if shouldSkipActiveProbe(leg, isStallWakeup, nowNano) {
				leg.consecutiveFails.Store(0)
				healthyCount++
				continue
			}
			spd, err := e.probeLegHealth(leg, 5*time.Second, true)
			if err == nil {
				if spd > 0 {
					leg.lastSpeedBps.Store(spd)
				}
				leg.touchHealthy()
				leg.consecutiveFails.Store(0)
				healthyCount++
				continue
			}

			select {
			case <-e.stopCh:
				return
			case <-time.After(350 * time.Millisecond):
			}
			spd2, err2 := e.probeLegHealth(leg, 5*time.Second, true)
			if err2 == nil {
				if spd2 > 0 {
					leg.lastSpeedBps.Store(spd2)
				}
				leg.touchHealthy()
				leg.consecutiveFails.Store(0)
				healthyCount++
				continue
			}

			leg.penalize(45 * time.Second)

			recovered := false
			if allowMasquePool {
				idCtx, idCancel := e.contextWithStopTimeout(5 * time.Second)
				id, idErr := e.getOrEnrollMciMasque(idCtx)
				idCancel()
				if idErr == nil && id != nil {
					masquePool := e.buildAetherMaskDialList(id, e.profile.SavedWarpEndpoint)
					if len(masquePool) == 0 {
						masquePool = id.endpoints
					}
					if len(masquePool) > 0 {
						picks := selectDistinctMciMasqueCandidates(masquePool, e.snapshotMciLegs(), 3)
						if len(picks) == 0 {
							for k := 0; k < 3; k++ {
								picks = append(picks, masquePool[(masqueCursor+k)%len(masquePool)])
							}
							masqueCursor += 3
						}
						for _, ep := range picks {
							if !e.running.Load() {
								break
							}
							dCtx, dCancel := e.contextWithStopTimeout(8500 * time.Millisecond)
							newLeg, dErr := e.dialMciMasqueAutoLeg(dCtx, id, ep, fmt.Sprintf("masque-rot-%d", time.Now().UnixNano()), plan)
							dCancel()
							if dErr == nil && newLeg != nil {
								e.addMciSwarmLeg(newLeg)
								e.retireMciLeg(leg)
								recovered = true
								healthyCount++
								break
							}
						}
					}
				}
			}

			if !recovered && plan.AllowWireGuard {
				for tried := 0; tried < 3 && len(candidates) > 0 && e.running.Load(); tried++ {
					ep := candidates[candCursor%len(candidates)]
					candCursor++
					pCtx, pCancel := e.contextWithStopTimeout(5200 * time.Millisecond)
					win, newBps, pErr := e.probeMciWarpEndpointWithSpeed(pCtx, ep, privHex, peerHex, localAddr, reservedBytes, plan.SendQuicDecoys, true)
					pCancel()
					if pErr == nil && win != nil {
						newLeg := &mciSwarmLeg{
							id:        fmt.Sprintf("wg-rot-%d", time.Now().UnixNano()),
							kind:      "wg",
							ep:        win.ep,
							dev:       win.dev,
							net:       win.net,
							createdAt: time.Now(),
						}
						newLeg.lastSpeedBps.Store(newBps)
						newLeg.touchHealthy()
						e.addMciSwarmLeg(newLeg)
						e.retireMciLeg(leg)
						recovered = true
						healthyCount++
						break
					}
				}
			}

			if !recovered && e.running.Load() {
				e.retireMciLeg(leg)
			}
		}

		if healthyCount > 0 {
			e.refreshMciConnectedBanner()
			continue
		}

		if e.running.Load() {
			ensureMasqueCapacity()
			hasLiveLeg := false
			for _, cur := range e.snapshotMciLegs() {
				if cur != nil && !cur.retired.Load() {
					hasLiveLeg = true
					break
				}
			}
			if hasLiveLeg {
				e.refreshMciConnectedBanner()
				continue
			}
			if e.running.Load() {
				e.markFailed(
					"مسیر Aether قطع شد؛ لطفاً اینترنت را بررسی کرده و دوباره متصل شوید.",
					"قطع مسیر Aether",
				)
				return
			}
		}
	}
}

func (e *Engine) resolveMciFastDNS(query []byte) ([]byte, error) {
	if len(query) <= 12 {
		return nil, errors.New("invalid dns query")
	}
	prefIPs, hasCustomOnlyDoH := e.preferredCustomDnsIPsForQuery(query)
	if len(prefIPs) > 0 && !hasCustomOnlyDoH {
		if curNet := e.getActiveMciWgNet(); curNet != nil && e.warpReady.Load() {
			for _, ip := range prefIPs {
				ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
				wgUDP, err := curNet.DialContext(ctx, "udp", net.JoinHostPort(ip, "53"))
				cancel()
				if err != nil {
					continue
				}
				_ = wgUDP.SetDeadline(time.Now().Add(1500 * time.Millisecond))
				if _, wErr := wgUDP.Write(query); wErr != nil {
					_ = wgUDP.Close()
					continue
				}
				rbuf := make([]byte, 4096)
				rn, rErr := wgUDP.Read(rbuf)
				_ = wgUDP.Close()
				if rErr == nil && rn > 12 {
					return append([]byte(nil), rbuf[:rn]...), nil
				}
			}
		}
		if resp, err := e.resolveViaDoH(query); err == nil && len(resp) > 12 {
			return resp, nil
		}
		return nil, errors.New("mci custom dns timeout")
	}

	resCh := make(chan []byte, 2)

	if curNet := e.getActiveMciWgNet(); curNet != nil && e.warpReady.Load() && !hasCustomOnlyDoH {
		go func(wgN *netstack.Net) {
			defer func() { _ = recover() }()
			ctx, cancel := context.WithTimeout(context.Background(), 1800*time.Millisecond)
			defer cancel()
			wgUDP, err := wgN.DialContext(ctx, "udp", "1.1.1.1:53")
			if err != nil {
				return
			}
			defer wgUDP.Close()
			_ = wgUDP.SetDeadline(time.Now().Add(1600 * time.Millisecond))
			if _, wErr := wgUDP.Write(query); wErr != nil {
				return
			}
			rbuf := make([]byte, 4096)
			if rn, rErr := wgUDP.Read(rbuf); rErr == nil && rn > 12 {
				select {
				case resCh <- append([]byte(nil), rbuf[:rn]...):
				default:
				}
			}
		}(curNet)
	}

	go func() {
		defer func() { _ = recover() }()
		if resp, err := e.resolveViaDoH(query); err == nil && len(resp) > 12 {
			select {
			case resCh <- resp:
			default:
			}
		}
	}()

	select {
	case resp := <-resCh:
		return resp, nil
	case <-time.After(2600 * time.Millisecond):
		return nil, errors.New("mci fast dns timeout")
	}
}

type WarpScannedEndpoint struct {
	Endpoint  string `json:"endpoint"`
	LatencyMs int64  `json:"latency_ms"`
	Ok        bool   `json:"ok"`
	Proto     string `json:"proto,omitempty"`
	IPFamily  string `json:"ip_family,omitempty"`
}

type warpScanResponse struct {
	Ok        bool                  `json:"ok"`
	Endpoints []WarpScannedEndpoint `json:"endpoints"`
	Best      string                `json:"best,omitempty"`
	Error     string                `json:"error"`
}

// ScanWarpEndpointsJSON probes candidate Cloudflare WARP endpoints and returns reachable ones sorted by latency.
func ScanWarpEndpointsJSON(privB64, peerPubB64 string) string {
	return ScanWarpEndpointsWithModeJSON(privB64, peerPubB64, false, "all")
}

// ScanWarpEndpointsDeepJSON probes dual-stack IPv4+IPv6 MASQUE (H2+H3) and WireGuard UDP endpoints.
func ScanWarpEndpointsDeepJSON(privB64, peerPubB64 string, deepScan bool) string {
	return ScanWarpEndpointsWithModeJSON(privB64, peerPubB64, deepScan, "all")
}

func probeMasqueTlsLatencyMs(ctx context.Context, ep string) (int64, bool) {
	normEp := normalizeAetherMaskEndpoint(ep)
	if normEp == "" {
		return 0, false
	}
	d := &net.Dialer{Timeout: 2500 * time.Millisecond}
	t0 := time.Now()
	raw, err := d.DialContext(ctx, "tcp", normEp)
	if err != nil {
		return 0, false
	}
	tConn := tls.Client(raw, &tls.Config{
		ServerName:         defaultMasqueSni,
		NextProtos:         []string{"h2", "http/1.1"},
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			return verifyMasquePeerSpki(rawCerts, nil)
		},
	})
	hErr := tConn.HandshakeContext(ctx)
	_ = tConn.Close()
	if hErr != nil {
		return 0, false
	}
	ms := time.Since(t0).Milliseconds()
	if ms < 1 {
		ms = 1
	}
	return ms, true
}

func probeMasqueH3LatencyMs(ctx context.Context, ep string) (int64, bool) {
	normEp := normalizeAetherMaskEndpoint(ep)
	if normEp == "" {
		return 0, false
	}
	rAddr, rErr := net.ResolveUDPAddr("udp", normEp)
	if rErr != nil {
		return 0, false
	}
	udpNet := "udp4"
	if rAddr.IP != nil && rAddr.IP.To4() == nil {
		udpNet = "udp6"
	}
	uConn, uErr := net.ListenUDP(udpNet, nil)
	if uErr != nil {
		return 0, false
	}
	qtr := &quic.Transport{Conn: uConn, ConnectionIDLength: 16}
	defer func() {
		_ = qtr.Close()
		_ = uConn.Close()
	}()
	t0 := time.Now()
	qConn, qErr := qtr.Dial(ctx, rAddr, &tls.Config{
		ServerName:         defaultMasqueSni,
		NextProtos:         []string{"h3"},
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			return verifyMasquePeerSpki(rawCerts, nil)
		},
	}, &quic.Config{
		EnableDatagrams: true,
		MaxIdleTimeout:  3 * time.Second,
	})
	if qErr != nil {
		return 0, false
	}
	ms := time.Since(t0).Milliseconds()
	_ = qConn.CloseWithError(0, "scan-h3")
	if ms < 1 {
		ms = 1
	}
	return ms, true
}

func normalizeWarpScanIPMode(ipMode string) string {
	switch strings.ToLower(strings.TrimSpace(ipMode)) {
	case "ipv4", "v4", "4":
		return "ipv4"
	case "ipv6", "v6", "6":
		return "ipv6"
	default:
		return "all"
	}
}

// sampleEndpointsFromCidrs deterministically samples diverse usable IPv4 endpoints across real public CIDRs in O(count) memory.
func sampleEndpointsFromCidrs(cidrs []string, ports []string, total int, seed uint64) []string {
	if len(cidrs) == 0 || len(ports) == 0 || total <= 0 {
		return nil
	}
	type parsedNet struct {
		base uint32
		size uint64
	}
	nets := make([]parsedNet, 0, len(cidrs))
	for _, raw := range cidrs {
		pfx, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil || !pfx.Addr().Is4() {
			continue
		}
		bits := pfx.Bits()
		if bits > 30 {
			bits = 30
		}
		hostBits := uint(32 - bits)
		size := uint64(1) << hostBits
		b := pfx.Masked().Addr().As4()
		base := binary.BigEndian.Uint32(b[:])
		if size > 4 {
			base += 1
			size -= 2
		}
		nets = append(nets, parsedNet{base: base, size: size})
	}
	if len(nets) == 0 {
		return nil
	}
	out := make([]string, 0, total)
	seen := make(map[string]bool, total)
	// Golden-ratio prime mixing guarantees broad, evenly spread coverage across every CIDR without clustering.
	for i := 0; i < total; i++ {
		ni := (i + int(seed%uint64(len(nets)))) % len(nets)
		pn := nets[ni]
		h := (uint64(i)*2654435761 + seed*11400714819323198485 + uint64(ni)*40503) % pn.size
		ipVal := pn.base + uint32(h)
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], ipVal)
		// Avoid .0 / .255 boundary hosts
		if b[3] == 0 {
			b[3] = 1
		} else if b[3] == 255 {
			b[3] = 254
		}
		ipStr := fmt.Sprintf("%d.%d.%d.%d", b[0], b[1], b[2], b[3])
		port := ports[(i+int(seed))%len(ports)]
		ep := net.JoinHostPort(ipStr, port)
		if !seen[ep] {
			seen[ep] = true
			out = append(out, ep)
		}
	}
	return out
}

func buildWarpScanCandidateSets(deepScan bool, ipMode string) (masqueCandidates, wgCandidates []string) {
	normMode := normalizeWarpScanIPMode(ipMode)
	allowV4 := normMode != "ipv6"
	allowV6 := normMode != "ipv4"

	masqueSeen := make(map[string]bool, 512)
	masqueCandidates = make([]string, 0, 512)
	addMasque := func(raw string) {
		norm := normalizeAetherMaskEndpoint(raw)
		if norm == "" {
			return
		}
		isV6 := isIPv6MaskEndpoint(norm)
		if (isV6 && !allowV6) || (!isV6 && !allowV4) {
			return
		}
		if !masqueSeen[norm] {
			masqueSeen[norm] = true
			masqueCandidates = append(masqueCandidates, norm)
		}
	}
	if allowV4 {
		for _, ep := range mciMasqueEndpoints {
			addMasque(ep)
		}
		// Always seed diverse samples from all official Cloudflare anycast CIDRs.
		baseSeed := uint64(time.Now().Unix() / 60)
		for _, ep := range sampleEndpointsFromCidrs(aetherMasqueV4Cidrs, []string{"443", "8443", "4443", "8095"}, 48, baseSeed) {
			addMasque(ep)
		}
		if deepScan {
			for _, sub := range mciMasqueSubnets {
				addMasque(net.JoinHostPort(sub, "443"))
				addMasque(net.JoinHostPort(sub, "8443"))
				addMasque(net.JoinHostPort(sub, "4443"))
				addMasque(net.JoinHostPort(sub, "8095"))
			}
			// Sample massively across official Cloudflare IPv4 anycast CIDRs for Deep / Thorough / Ironclad Scan.
			for _, ep := range sampleEndpointsFromCidrs(aetherMasqueV4Cidrs, []string{"443", "8443", "4443", "8095", "2053", "2083", "2087", "2096"}, 280, baseSeed+17) {
				addMasque(ep)
			}
		}
	}
	if allowV6 {
		for _, sub6 := range mciMasqueIPv6Subnets {
			addMasque(net.JoinHostPort(sub6, "443"))
			addMasque(net.JoinHostPort(sub6, "8443"))
			if deepScan {
				addMasque(net.JoinHostPort(sub6, "4443"))
				addMasque(net.JoinHostPort(sub6, "8095"))
			}
		}
	}

	capHint := len(defaultWarpFallbackEndpoints) + len(mciWarpExtraEndpoints) + len(mciWarpIPv6Endpoints) + 64
	if deepScan {
		capHint += len(warpDeepScanExtraEndpoints) + 256
	}
	wgCandidates = make([]string, 0, capHint)
	seen := make(map[string]bool, capHint)
	addCand := func(raw string) {
		nep := normalizeAetherUdpEndpoint(raw)
		if nep == "" {
			return
		}
		isV6 := isIPv6MaskEndpoint(nep)
		if (isV6 && !allowV6) || (!isV6 && !allowV4) {
			return
		}
		if !seen[nep] {
			seen[nep] = true
			wgCandidates = append(wgCandidates, nep)
		}
	}
	if allowV4 {
		for _, ep := range defaultWarpFallbackEndpoints {
			addCand(ep)
		}
		for _, ep := range mciWarpExtraEndpoints {
			addCand(ep)
		}
		baseSeed := uint64(time.Now().Unix() / 60)
		for _, ep := range sampleEndpointsFromCidrs(aetherWarpV4Cidrs, aetherWarpScanPorts, 64, baseSeed+3) {
			addCand(ep)
		}
		if deepScan {
			for _, ep := range warpDeepScanExtraEndpoints {
				addCand(ep)
			}
			for _, ep := range sampleEndpointsFromCidrs(aetherWarpV4Cidrs, aetherWarpScanPorts, 240, baseSeed+31) {
				addCand(ep)
			}
		}
	}
	if allowV6 {
		for _, ep6 := range mciWarpIPv6Endpoints {
			addCand(ep6)
		}
	}
	return masqueCandidates, wgCandidates
}

// normalizeAetherScanMode normalizes the 5 Aether Scan Mode levels (turbo, balanced, thorough, verified, ironclad).
func normalizeAetherScanMode(raw string, legacyDeep bool) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "turbo", "fast":
		return "turbo"
	case "balanced", "default", "normal":
		return "balanced"
	case "thorough", "deep":
		return "thorough"
	case "verified", "verify":
		return "verified"
	case "ironclad", "strict", "max":
		return "ironclad"
	default:
		if legacyDeep {
			return "thorough"
		}
		return "balanced"
	}
}

// parseWarpScanIpAndMode splits an optional "ipMode|scanMode" payload so Android can pass
// all 5 scan modes over the existing scanWarpEndpointsWithMode JNI signature cleanly.
func parseWarpScanIpAndMode(raw string, legacyDeep bool) (ipMode string, scanMode string) {
	parts := strings.SplitN(strings.TrimSpace(raw), "|", 2)
	ipMode = strings.ToLower(strings.TrimSpace(parts[0]))
	if ipMode == "" {
		ipMode = "all"
	}
	if len(parts) == 2 && strings.TrimSpace(parts[1]) != "" {
		scanMode = normalizeAetherScanMode(parts[1], legacyDeep)
	} else {
		scanMode = normalizeAetherScanMode("", legacyDeep)
	}
	return ipMode, scanMode
}

type warpScanModeConfig struct {
	useDeepPool      bool
	workers          int
	budget           time.Duration
	masqueTimeout    time.Duration
	wgTimeout        time.Duration
	masqueLimit      int
	wgLimit          int
	h3All            bool
	verifyPass       bool
	earlyStopResults int
}

func warpScanProfileForMode(scanMode string) warpScanModeConfig {
	switch normalizeAetherScanMode(scanMode, false) {
	case "turbo":
		return warpScanModeConfig{
			useDeepPool:      false,
			workers:          24,
			budget:           4200 * time.Millisecond,
			masqueTimeout:    1150 * time.Millisecond,
			wgTimeout:        1500 * time.Millisecond,
			masqueLimit:      18,
			wgLimit:          14,
			h3All:            false,
			verifyPass:       false,
			earlyStopResults: 6,
		}
	case "thorough":
		return warpScanModeConfig{
			useDeepPool:      true,
			workers:          18,
			budget:           13 * time.Second,
			masqueTimeout:    2600 * time.Millisecond,
			wgTimeout:        3000 * time.Millisecond,
			masqueLimit:      0,
			wgLimit:          0,
			h3All:            true,
			verifyPass:       false,
			earlyStopResults: 0,
		}
	case "verified":
		return warpScanModeConfig{
			useDeepPool:      false,
			workers:          14,
			budget:           12 * time.Second,
			masqueTimeout:    2800 * time.Millisecond,
			wgTimeout:        3200 * time.Millisecond,
			masqueLimit:      42,
			wgLimit:          30,
			h3All:            false,
			verifyPass:       true,
			earlyStopResults: 0,
		}
	case "ironclad":
		return warpScanModeConfig{
			useDeepPool:      true,
			workers:          16,
			budget:           18 * time.Second,
			masqueTimeout:    3200 * time.Millisecond,
			wgTimeout:        3600 * time.Millisecond,
			masqueLimit:      0,
			wgLimit:          0,
			h3All:            true,
			verifyPass:       true,
			earlyStopResults: 0,
		}
	default: // balanced
		return warpScanModeConfig{
			useDeepPool:      false,
			workers:          14,
			budget:           8500 * time.Millisecond,
			masqueTimeout:    2200 * time.Millisecond,
			wgTimeout:        2600 * time.Millisecond,
			masqueLimit:      0,
			wgLimit:          0,
			h3All:            false,
			verifyPass:       false,
			earlyStopResults: 0,
		}
	}
}

// ScanWarpEndpointsWithModeJSON probes Cloudflare MASQUE (H2 TCP & H3 QUIC) and WireGuard UDP endpoints
// across IPv4, IPv6, or both ("all") concurrently and returns strictly verified results sorted by latency.
func ScanWarpEndpointsWithModeJSON(privB64, peerPubB64 string, deepScan bool, ipMode string) string {
	encodeScan := func(resp warpScanResponse) string {
		if resp.Endpoints == nil {
			resp.Endpoints = []WarpScannedEndpoint{}
		}
		b, err := json.Marshal(resp)
		if err != nil {
			return `{"ok":false,"endpoints":[],"error":"marshal error"}`
		}
		return string(b)
	}

	privRaw, err1 := base64.StdEncoding.DecodeString(strings.TrimSpace(privB64))
	if err1 != nil || len(privRaw) != 32 {
		return encodeScan(warpScanResponse{
			Ok:        false,
			Endpoints: []WarpScannedEndpoint{},
			Error:     "کلید خصوصی Aether نامعتبر است",
		})
	}

	peerStr := strings.TrimSpace(peerPubB64)
	if peerStr == "" {
		peerStr = defaultWarpPeerPubKey
	}
	peerRaw, err2 := base64.StdEncoding.DecodeString(peerStr)
	if err2 != nil || len(peerRaw) != 32 {
		return encodeScan(warpScanResponse{
			Ok:        false,
			Endpoints: []WarpScannedEndpoint{},
			Error:     "کلید عمومی سرور Aether نامعتبر است",
		})
	}

	privHex := hex.EncodeToString(privRaw)
	peerHex := hex.EncodeToString(peerRaw)
	localAddr := netip.MustParseAddr("172.16.0.2")

	cleanIpMode, scanMode := parseWarpScanIpAndMode(ipMode, deepScan)
	sc := warpScanProfileForMode(scanMode)
	masqueCandidates, wgCandidates := buildWarpScanCandidateSets(sc.useDeepPool, cleanIpMode)
	if sc.masqueLimit > 0 && len(masqueCandidates) > sc.masqueLimit {
		masqueCandidates = masqueCandidates[:sc.masqueLimit]
	}
	if sc.wgLimit > 0 && len(wgCandidates) > sc.wgLimit {
		wgCandidates = wgCandidates[:sc.wgLimit]
	}

	scanCtx, scanCancel := context.WithTimeout(context.Background(), sc.budget)
	defer scanCancel()

	tmpEng := &Engine{
		profile: ClientProfile{
			Mode:   "aether",
			Regime: "masque",
		},
	}

	var mu sync.Mutex
	bestByEp := make(map[string]WarpScannedEndpoint, len(masqueCandidates)+len(wgCandidates))
	recordResult := func(ep string, ms int64, proto string) {
		fam := "ipv4"
		if isIPv6MaskEndpoint(ep) {
			fam = "ipv6"
		}
		mu.Lock()
		prev, exists := bestByEp[ep]
		if !exists || ms < prev.LatencyMs {
			bestByEp[ep] = WarpScannedEndpoint{
				Endpoint:  ep,
				LatencyMs: ms,
				Ok:        true,
				Proto:     proto,
				IPFamily:  fam,
			}
		}
		count := len(bestByEp)
		mu.Unlock()
		if sc.earlyStopResults > 0 && count >= sc.earlyStopResults {
			scanCancel()
		}
	}

	sem := make(chan struct{}, sc.workers)
	var wg sync.WaitGroup

	// 1. Scan MASQUE H2 (TCP TLS/SPKI-pinned) & MASQUE H3 (QUIC TLS/SPKI-pinned) on IPv4 + IPv6
	for idx, ep := range masqueCandidates {
		if scanCtx.Err() != nil {
			break
		}
		wg.Add(1)
		go func(candidate string) {
			defer func() { _ = recover() }()
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-scanCtx.Done():
				return
			}
			defer func() { <-sem }()

			epCtx, epCancel := context.WithTimeout(scanCtx, sc.masqueTimeout)
			ms, ok := probeMasqueTlsLatencyMs(epCtx, candidate)
			epCancel()
			if ok && sc.verifyPass {
				vCtx, vCancel := context.WithTimeout(scanCtx, sc.masqueTimeout)
				vMs, vOk := probeMasqueTlsLatencyMs(vCtx, candidate)
				vCancel()
				if !vOk {
					ok = false
				} else if vMs > ms {
					ms = (ms + vMs) / 2
				}
			}
			if ok {
				recordResult(candidate, ms, "masque-h2")
			}
		}(ep)

		if sc.h3All || idx < 16 || isIPv6MaskEndpoint(ep) {
			wg.Add(1)
			go func(candidate string) {
				defer func() { _ = recover() }()
				defer wg.Done()
				select {
				case sem <- struct{}{}:
				case <-scanCtx.Done():
					return
				}
				defer func() { <-sem }()

				epCtx, epCancel := context.WithTimeout(scanCtx, sc.masqueTimeout)
				ms, ok := probeMasqueH3LatencyMs(epCtx, candidate)
				epCancel()
				if ok && sc.verifyPass {
					vCtx, vCancel := context.WithTimeout(scanCtx, sc.masqueTimeout)
					vMs, vOk := probeMasqueH3LatencyMs(vCtx, candidate)
					vCancel()
					if !vOk {
						ok = false
					} else if vMs > ms {
						ms = (ms + vMs) / 2
					}
				}
				if ok {
					recordResult(candidate, ms, "masque-h3")
				}
			}(ep)
		}
	}

	// 2. Scan WireGuard UDP endpoints (IPv4 + IPv6) with genuine Noise handshake + netstack verification
	for _, ep := range wgCandidates {
		if scanCtx.Err() != nil {
			break
		}
		wg.Add(1)
		go func(candidate string) {
			defer func() { _ = recover() }()
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-scanCtx.Done():
				return
			}
			defer func() { <-sem }()

			epCtx, epCancel := context.WithTimeout(scanCtx, sc.wgTimeout)
			t0 := time.Now()
			win, pErr := tmpEng.probeWarpEndpoint(epCtx, candidate, privHex, peerHex, localAddr, [3]byte{}, 4)
			epCancel()
			if pErr == nil && win != nil {
				ms := time.Since(t0).Milliseconds()
				if ms < 1 {
					ms = 1
				}
				if win.dev != nil {
					win.dev.Close()
				}
				if sc.verifyPass {
					vCtx, vCancel := context.WithTimeout(scanCtx, sc.wgTimeout)
					t1 := time.Now()
					win2, vErr := tmpEng.probeWarpEndpoint(vCtx, candidate, privHex, peerHex, localAddr, [3]byte{}, 4)
					vCancel()
					if vErr != nil || win2 == nil {
						return
					}
					if win2.dev != nil {
						win2.dev.Close()
					}
					ms2 := time.Since(t1).Milliseconds()
					if ms2 > ms {
						ms = (ms + ms2) / 2
					}
				}
				recordResult(win.ep, ms, "wireguard")
			}
		}(ep)
	}
	wg.Wait()

	results := make([]WarpScannedEndpoint, 0, len(bestByEp))
	for _, r := range bestByEp {
		results = append(results, r)
	}
	sort.Slice(results, func(i, j int) bool {
		if results[i].LatencyMs != results[j].LatencyMs {
			return results[i].LatencyMs < results[j].LatencyMs
		}
		return results[i].Endpoint < results[j].Endpoint
	})

	if len(results) == 0 {
		return encodeScan(warpScanResponse{
			Ok:        false,
			Endpoints: []WarpScannedEndpoint{},
			Error:     "هیچ اندپوینت Aether پاسخ نداد",
		})
	}
	return encodeScan(warpScanResponse{
		Ok:        true,
		Endpoints: results,
		Best:      results[0].Endpoint,
		Error:     "",
	})
}

// startXrayWithWarpInWarpSession verifies the internal Free Xray bridge (with auto-regime anti-DPI fallback)
// and chains nested Aether WARP-in-WARP (Germany/EU shield) strictly over that Free Xray tunnel.
func (e *Engine) startXrayWithWarpInWarpSession() {
	defer func() { _ = recover() }()
	bridgeAddr := strings.TrimSpace(e.freeBridgeSocksAddr)
	if bridgeAddr == "" {
		e.markFailed("پورت داخلی پل Xray آماده نیست.", "خطای راه‌اندازی لایه امنیت بالا")
		return
	}

	deadline := time.Now().Add(time.Duration(e.timeoutSec) * time.Second)
	isAutoRegime := strings.EqualFold(strings.TrimSpace(e.profile.Regime), "auto")
	domesticSplit := e.hasDomesticBypassEnabled()
	var candidates []xrayCandidateSpec
	if isAutoRegime {
		candidates = buildXrayAdaptiveCandidateConfigsWithOptions(e.profile.XrayConfigJSON, e.profile.Regime, 0, e.profile.AdBlocker, domesticSplit)
	}

	bridgeReady := false
	for attempt := 0; attempt < 3 && e.running.Load() && time.Now().Before(deadline); attempt++ {
		if probeSocks5Target(bridgeAddr, "1.1.1.1", 443, "cloudflare-dns.com", 4500*time.Millisecond) == nil {
			bridgeReady = true
			break
		}
		if probeSocks5Target(bridgeAddr, "cp.cloudflare.com", 80, "", 3800*time.Millisecond) == nil {
			bridgeReady = true
			break
		}
		if isAutoRegime && attempt == 0 && len(candidates) > 1 {
			_, bridgePort := splitHostPortWithDefault(bridgeAddr, "127.0.0.1", 0)
			for _, cand := range candidates[1:] {
				if !e.running.Load() || !time.Now().Before(deadline) {
					break
				}
				e.activeTransport.Store("امنیت بالا (۱/۲): آزمایش مسیر " + cand.Label + " روی سرور رایگان...")
				ap, apErr := allocateFreeLoopbackAddrPort()
				if apErr != nil {
					continue
				}
				probeCfgJSON := prepareXrayConfigForEngineWithAllOptions(cand.ConfigJSON, int(ap.Port()), e.profile.AdBlocker, domesticSplit)
				xcfg, loadErr := xraycore.LoadConfig("json", strings.NewReader(probeCfgJSON))
				if loadErr != nil {
					continue
				}
				probeSrv, newErr := xraycore.New(xcfg)
				if newErr != nil {
					continue
				}
				if sErr := probeSrv.Start(); sErr != nil {
					_ = probeSrv.Close()
					continue
				}
				pErr := probeSocks5Target(ap.String(), "1.1.1.1", 443, "cloudflare-dns.com", 4500*time.Millisecond)
				if pErr != nil {
					pErr = probeSocks5Target(ap.String(), "cp.cloudflare.com", 80, "", 4000*time.Millisecond)
				}
				_ = probeSrv.Close()
				if pErr == nil && e.running.Load() && bridgePort > 0 {
					e.mu.Lock()
					oldSrv := e.xrayServer
					e.xrayServer = nil
					e.mu.Unlock()
					if oldSrv != nil {
						_ = oldSrv.Close()
					}
					finalJSON := prepareXrayConfigForEngineWithProxyOptions(
						cand.ConfigJSON,
						"127.0.0.1",
						bridgePort,
						"",
						"",
						"",
						0,
						e.profile.AdBlocker,
						domesticSplit,
					)
					if fCfg, fLoadErr := xraycore.LoadConfig("json", strings.NewReader(finalJSON)); fLoadErr == nil {
						if fSrv, fNewErr := xraycore.New(fCfg); fNewErr == nil {
							if fStartErr := fSrv.Start(); fStartErr == nil {
								e.mu.Lock()
								if e.running.Load() {
									e.xrayServer = fSrv
									e.mu.Unlock()
									bridgeReady = true
									break
								}
								e.mu.Unlock()
								_ = fSrv.Close()
							} else {
								_ = fSrv.Close()
							}
						}
					}
				}
			}
			if bridgeReady {
				break
			}
		}
		select {
		case <-e.stopCh:
			return
		case <-time.After(350 * time.Millisecond):
		}
	}

	if !e.running.Load() {
		return
	}
	if !bridgeReady {
		e.markFailed("سرور رایگان V2Ray پاسخگو نبود؛ لطفاً سرور دیگری از مخزن انتخاب کنید.", "خطای مرحله اول (سرور رایگان)")
		return
	}

	upstreamDial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		timeout := 8 * time.Second
		if dl, ok := ctx.Deadline(); ok {
			rem := time.Until(dl)
			if rem > 0 && rem < timeout {
				timeout = rem
			}
		}
		return dialViaSocks5(bridgeAddr, addr, timeout)
	}
	e.startProxyViaWarpInWarpSession("سرور رایگان V2Ray", deadline, upstreamDial)
}

// startWireguardWithWarpInWarpSession brings up an internal WireGuard/AmneziaWG Free server session
// and chains nested Aether WARP-in-WARP (Germany/EU shield) strictly through it.
func (e *Engine) startWireguardWithWarpInWarpSession() {
	defer func() { _ = recover() }()
	e.activeTransport.Store("امنیت بالا (۱/۲): در حال اتصال به سرور رایگان WireGuard...")
	deadline := time.Now().Add(time.Duration(e.timeoutSec) * time.Second)
	awgSess, err := e.connectAmneziaWireguardInternal(deadline)
	if err != nil || awgSess == nil {
		if e.running.Load() {
			msg := "اتصال مرحله اول به سرور رایگان WireGuard برقرار نشد"
			if err != nil {
				msg += ": " + err.Error()
			}
			e.markFailed(msg, "خطای مرحله اول WireGuard")
		}
		return
	}
	e.mu.Lock()
	if !e.running.Load() {
		e.mu.Unlock()
		awgSess.Close()
		return
	}
	e.awgSess = awgSess
	e.mu.Unlock()

	upstreamDial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		return awgSess.Dial(ctx, network, addr)
	}
	e.startProxyViaWarpInWarpSession("سرور رایگان WireGuard", deadline, upstreamDial)
}

// startProxyViaWarpInWarpSession constructs a 2-layer nested WARP-in-WARP (Gool) session
// dialed strictly through the connected Free server upstreamDial so neither ISP nor the Free server
// can observe real user destinations or plaintext payloads.
func (e *Engine) startProxyViaWarpInWarpSession(
	upstreamLabel string,
	deadline time.Time,
	upstreamDial func(ctx context.Context, network, addr string) (net.Conn, error),
) {
	if !e.running.Load() || upstreamDial == nil {
		return
	}
	e.activeTransport.Store("امنیت بالا (۲/۲): دریافت کلید WARP-in-WARP آلمان از طریق " + upstreamLabel + "...")

	privB64 := strings.TrimSpace(e.profile.WarpPrivateKey)
	peerPubB64 := strings.TrimSpace(e.profile.WarpPeerPublicKey)
	if peerPubB64 == "" {
		peerPubB64 = defaultWarpPeerPubKey
	}
	reservedBytes := [3]byte{}
	if len(e.profile.WarpReserved) >= 3 {
		reservedBytes = [3]byte{
			byte(e.profile.WarpReserved[0] & 0xff),
			byte(e.profile.WarpReserved[1] & 0xff),
			byte(e.profile.WarpReserved[2] & 0xff),
		}
	}
	localIPStr := strings.TrimSpace(strings.Split(e.profile.WarpLocalIP, "/")[0])
	if localIPStr == "" {
		localIPStr = "172.16.0.2"
	}

	needWgReg := privB64 == "" || (reservedBytes[0]|reservedBytes[1]|reservedBytes[2]) == 0
	var wgAcctCh chan WarpAccountInfo
	if needWgReg {
		wgAcctCh = make(chan WarpAccountInfo, 1)
		go func() {
			defer func() { _ = recover() }()
			wgAcctCh <- registerWarpAccountWithDialer(upstreamDial)
		}()
	}

	enrollCtx, enrollCancel := e.contextWithStopTimeout(15 * time.Second)
	masqueID, mErr := enrollMciMasqueIdentityWithDialer(enrollCtx, upstreamDial)
	enrollCancel()
	if mErr != nil || masqueID == nil {
		if e.running.Load() {
			errTxt := "ثبت‌نام لایه WARP-in-WARP از طریق سرور رایگان برقرار نشد"
			if mErr != nil {
				errTxt += ": " + mErr.Error()
			}
			e.markFailed(errTxt, "خطای لایه امنیت بالا")
		}
		return
	}

	if needWgReg && wgAcctCh != nil {
		select {
		case acct := <-wgAcctCh:
			if acct.PrivateKey != "" {
				privB64 = acct.PrivateKey
			}
			if acct.PeerPublicKey != "" {
				peerPubB64 = acct.PeerPublicKey
			}
			if len(acct.Reserved) >= 3 {
				reservedBytes = [3]byte{
					byte(acct.Reserved[0] & 0xff),
					byte(acct.Reserved[1] & 0xff),
					byte(acct.Reserved[2] & 0xff),
				}
			}
			if acct.IPv4 != "" {
				localIPStr = strings.Split(acct.IPv4, "/")[0]
			}
		case <-time.After(1200 * time.Millisecond):
			// Drain in non-blocking way if already ready, otherwise proceed immediately with MASQUE-in-MASQUE
			select {
			case acct := <-wgAcctCh:
				if acct.PrivateKey != "" {
					privB64 = acct.PrivateKey
				}
				if acct.PeerPublicKey != "" {
					peerPubB64 = acct.PeerPublicKey
				}
				if len(acct.Reserved) >= 3 {
					reservedBytes = [3]byte{
						byte(acct.Reserved[0] & 0xff),
						byte(acct.Reserved[1] & 0xff),
						byte(acct.Reserved[2] & 0xff),
					}
				}
				if acct.IPv4 != "" {
					localIPStr = strings.Split(acct.IPv4, "/")[0]
				}
			default:
			}
		case <-e.stopCh:
			return
		}
	}

	privRaw, err1 := base64.StdEncoding.DecodeString(privB64)
	peerRaw, err2 := base64.StdEncoding.DecodeString(peerPubB64)
	localAddr, err3 := netip.ParseAddr(localIPStr)
	hasWgCreds := err1 == nil && len(privRaw) == 32 && err2 == nil && len(peerRaw) == 32 && err3 == nil
	privHex := ""
	peerHex := ""
	if hasWgCreds {
		privHex = hex.EncodeToString(privRaw)
		peerHex = hex.EncodeToString(peerRaw)
	}

	// Proven Cloudflare MASQUE gateways + enrolled endpoints + consumer-masque hostname fallback
	euMaskList := []string{
		"162.159.199.186:443",
		"162.159.198.183:443",
		"162.159.198.2:443",
		"162.159.199.2:443",
		"162.159.198.206:443",
		"162.159.199.48:443",
		"162.159.198.111:443",
		"162.159.199.161:443",
		"188.114.97.3:443",
		"consumer-masque.cloudflareclient.com:443",
	}
	seenEp := make(map[string]bool, len(euMaskList)+10)
	dialEps := make([]string, 0, len(euMaskList)+10)
	for _, ep := range euMaskList {
		if !seenEp[ep] {
			seenEp[ep] = true
			dialEps = append(dialEps, ep)
		}
	}
	for _, ep := range masqueID.endpoints {
		if len(dialEps) >= 16 {
			break
		}
		if !seenEp[ep] && !isIPv6MaskEndpoint(ep) {
			seenEp[ep] = true
			dialEps = append(dialEps, ep)
		}
	}

	innerWgEps := []string{
		"162.159.192.1:2408",
		"162.159.195.15:2408",
		"8.6.112.1:2408",
		"162.159.198.249:500",
	}

	dialNestedWarpLeg := func() (*mciSwarmLeg, error) {
		var errMu sync.Mutex
		var lastErr error
		setLastErr := func(err error) {
			if err == nil {
				return
			}
			errMu.Lock()
			if lastErr == nil {
				lastErr = err
			}
			errMu.Unlock()
		}

		for i := 0; i < len(dialEps) && i < 12 && e.running.Load() && time.Now().Before(deadline); i += 3 {
			end := i + 3
			if end > len(dialEps) {
				end = len(dialEps)
			}
			batchCtx, batchCancel := e.contextWithStopTimeout(15 * time.Second)
			winCh := make(chan *mciSwarmLeg, 3)
			var wg sync.WaitGroup
			batchBase := i
			for j, epAddr := range dialEps[i:end] {
				wg.Add(1)
				go func(ep string, slot int, baseIdx int) {
					defer func() { _ = recover() }()
					defer wg.Done()
					outerCtx, outerCancel := context.WithTimeout(batchCtx, 8*time.Second)
					outerLeg, oErr := e.dialMciMasqueLegWithDialer(
						outerCtx,
						masqueID,
						ep,
						fmt.Sprintf("free-outer-%d-%d", baseIdx+slot, time.Now().UnixNano()),
						upstreamDial,
						mciWarpMTU,
						nil,
					)
					outerCancel()
					if oErr != nil || outerLeg == nil {
						setLastErr(oErr)
						return
					}

					// Race BOTH inner WireGuard-over-MASQUE AND inner MASQUE-in-MASQUE concurrently
					// with fresh independent timeouts so one slow inner probe never starves the other.
					innerMaskEp := dialEps[(baseIdx+slot+1)%len(dialEps)]
					if innerMaskEp == ep && len(dialEps) > 1 {
						innerMaskEp = dialEps[(baseIdx+slot+2)%len(dialEps)]
					}
					innerCount := 1
					if hasWgCreds {
						innerCount = 2
					}
					innerWinCh := make(chan *mciSwarmLeg, innerCount)
					innerRaceCtx, innerRaceCancel := e.contextWithStopTimeout(7500 * time.Millisecond)
					var innerWg sync.WaitGroup

					if hasWgCreds {
						innerWg.Add(1)
						go func() {
							defer func() { _ = recover() }()
							defer innerWg.Done()
							innerWgEp := innerWgEps[(baseIdx+slot)%len(innerWgEps)]
							gLeg, gErr := e.dialGoolWgOverNetstack(
								innerRaceCtx,
								nil,
								outerLeg.net,
								"Free->"+ep,
								innerWgEp,
								privHex,
								peerHex,
								localAddr,
								reservedBytes,
								"wg",
							)
							if gErr != nil || gLeg == nil {
								setLastErr(gErr)
								return
							}
							select {
							case innerWinCh <- gLeg:
							default:
								gLeg.closeNow()
							}
						}()
					}

					innerWg.Add(1)
					go func() {
						defer func() { _ = recover() }()
						defer innerWg.Done()
						m2Leg, m2Err := e.dialMciMasqueLegWithDialer(
							innerRaceCtx,
							masqueID,
							innerMaskEp,
							fmt.Sprintf("free-inner-%d-%d", baseIdx+slot, time.Now().UnixNano()),
							outerLeg.net.DialContext,
							aetherInnerGoolMasqueMTU,
							nil,
						)
						if m2Err != nil || m2Leg == nil {
							setLastErr(m2Err)
							return
						}
						m2Leg.ep = "Free->" + ep + " -> " + innerMaskEp
						select {
						case innerWinCh <- m2Leg:
						default:
							m2Leg.closeNow()
						}
					}()

					go func() {
						defer func() { _ = recover() }()
						innerWg.Wait()
						close(innerWinCh)
					}()

					finalLeg := <-innerWinCh
					innerRaceCancel()
					if finalLeg == nil {
						outerLeg.closeNow()
						return
					}
					var outerCloseOnce sync.Once
					prevCancel := finalLeg.cancel
					finalLeg.cancel = func() {
						if prevCancel != nil {
							prevCancel()
						}
						outerCloseOnce.Do(func() {
							outerLeg.closeNow()
						})
					}
					go func() {
						defer func() { _ = recover() }()
						for extraInner := range innerWinCh {
							if extraInner != nil {
								extraInner.closeNow()
							}
						}
					}()

					select {
					case winCh <- finalLeg:
					default:
						finalLeg.closeNow()
					}
				}(epAddr, j, batchBase)
			}
			go func() {
				defer func() { _ = recover() }()
				wg.Wait()
				close(winCh)
			}()
			winner := <-winCh
			batchCancel()
			if winner != nil {
				go func() {
					defer func() { _ = recover() }()
					for extra := range winCh {
						if extra != nil {
							extra.closeNow()
						}
					}
				}()
				return winner, nil
			}
		}
		errMu.Lock()
		finalErr := lastErr
		errMu.Unlock()
		if finalErr == nil {
			finalErr = errors.New("proxy via warp-in-warp failed")
		}
		return nil, finalErr
	}

	e.activeTransport.Store("امنیت بالا (۲/۲): برقراری تونل دولایه WARP-in-WARP آلمان...")
	winLeg, wErr := dialNestedWarpLeg()
	if wErr != nil || winLeg == nil {
		if e.running.Load() {
			errMsg := "لایه امنیت بالا (WARP-in-WARP آلمان) روی این سرور رایگان پاسخ نداد؛ لطفاً سرور یا مخزن دیگری را امتحان کنید."
			if wErr != nil && strings.TrimSpace(wErr.Error()) != "" {
				errMsg += " (" + wErr.Error() + ")"
			}
			e.markFailed(errMsg, "خطای WARP-in-WARP")
		}
		return
	}

	e.addMciSwarmLeg(winLeg)
	e.activeWarpEP.Store(winLeg.ep)
	e.markConnected("امنیت بالا فعال · سرور رایگان ← WARP-in-WARP آلمان", true)

	// Thermal-conscious supervisor: keeps traffic strictly inside Free -> WARP-in-WARP (zero direct leak)
	go func() {
		defer func() { _ = recover() }()
		ticker := time.NewTicker(18 * time.Second)
		defer ticker.Stop()
		for e.running.Load() {
			select {
			case <-e.stopCh:
				return
			case <-e.mciStallSig:
			case <-ticker.C:
			}
			if !e.running.Load() {
				return
			}
			legs := e.snapshotMciLegs()
			healthy := 0
			nowNano := time.Now().UnixNano()
			for _, leg := range legs {
				if leg == nil || leg.retired.Load() {
					continue
				}
				if shouldSkipActiveProbe(leg, false, nowNano) {
					healthy++
					continue
				}
				if _, err := e.probeLegHealth(leg, 5*time.Second, false); err == nil {
					leg.touchHealthy()
					healthy++
				} else {
					if newLeg, rErr := dialNestedWarpLeg(); rErr == nil && newLeg != nil {
						e.addMciSwarmLeg(newLeg)
						e.retireMciLeg(leg)
						e.activeWarpEP.Store(newLeg.ep)
						healthy++
					}
				}
			}
			if healthy == 0 && e.running.Load() {
				if newLeg, rErr := dialNestedWarpLeg(); rErr == nil && newLeg != nil {
					e.addMciSwarmLeg(newLeg)
					e.activeWarpEP.Store(newLeg.ep)
				}
			}
		}
	}()
}

