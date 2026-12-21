//! Rule preset expansion implementing `BypassCn` (L0-L8 ladder), `Allowlist`,
//! `Upstream`, and `PurifyOnly`.

use ipnet::IpNet;
use xo_core::key::normalize_domain;
use xo_core::{XoProfileIR, XoRuleIR, XoRuleMatcher, XoRuleModifiers, XoRuleOrigin, XoRulePreset};

/// Private/reserved CIDRs routed `DIRECT` at L0 with `no-resolve`.
/// Note: `198.18.0.0/15` is intentionally excluded so Fake-IP traffic is never bypassed.
const PRIVATE_CIDRS: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.2.0/24",
    "192.168.0.0/16",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "255.255.255.255/32",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
];

/// LAN, mDNS, NTP, and OS captive-portal domains routed `DIRECT` at L0.
const LOCAL_DIRECT_SUFFIXES: &[&str] = &[
    "local",
    "localhost",
    "lan",
    "home.arpa",
    "internal",
    "intranet",
    "pool.ntp.org",
    "time.apple.com",
    "time.windows.com",
    "time.cloudflare.com",
    "time.google.com",
    "ntp.aliyun.com",
    "ntp.tencent.com",
    "msftconnecttest.com",
    "msftncsi.com",
    "captive.apple.com",
];

/// Calibrated anti-false-positive proxy domains (L1):
/// IP/DNS leak checks, AI platforms, Google/YouTube, developer ecosystems,
/// social/messaging, streaming media, and global cloud productivity.
const CALIBRATED_PROXY_DOMAINS: &[&str] = &[
    // IP / DNS leak checks
    "ipleak.net",
    "browserleaks.com",
    "dnsleaktest.com",
    "whoer.net",
    "ipinfo.io",
    "ip.sb",
    "ifconfig.me",
    "icanhazip.com",
    "ipify.org",
    "ipapi.co",
    "scamalytics.com",
    // AI & LLM platforms
    "openai.com",
    "chatgpt.com",
    "oaistatic.com",
    "oaiusercontent.com",
    "anthropic.com",
    "claude.ai",
    "gemini.google.com",
    "aistudio.google.com",
    "makersuite.google.com",
    "deepmind.com",
    "perplexity.ai",
    "x.ai",
    "grok.com",
    "poe.com",
    "huggingface.co",
    "hf.space",
    "cohere.com",
    "mistral.ai",
    "midjourney.com",
    "cursor.sh",
    "cursor.com",
    "copilot.github.com",
    "openrouter.ai",
    "groq.com",
    "together.ai",
    "replicate.com",
    "elevenlabs.io",
    "suno.com",
    "runwayml.com",
    // Google & YouTube
    "google.com",
    "google.co.jp",
    "google.com.hk",
    "google.com.tw",
    "googleapis.com",
    "gstatic.com",
    "googleusercontent.com",
    "googlevideo.com",
    "youtube.com",
    "youtu.be",
    "ytimg.com",
    "ggpht.com",
    "gmail.com",
    "googlemail.com",
    "gvt1.com",
    "gvt2.com",
    "android.com",
    "chromium.org",
    "appspot.com",
    "firebaseapp.com",
    "web.app",
    "withgoogle.com",
    // Developer & open-source
    "github.com",
    "githubusercontent.com",
    "githubassets.com",
    "github.io",
    "ghcr.io",
    "gitlab.com",
    "bitbucket.org",
    "stackoverflow.com",
    "stackexchange.com",
    "npmjs.org",
    "npmjs.com",
    "crates.io",
    "rust-lang.org",
    "pypi.org",
    "pythonhosted.org",
    "rubygems.org",
    "pkg.go.dev",
    "golang.org",
    "docker.com",
    "docker.io",
    "cloudflare.com",
    "cloudflareinsights.com",
    "vercel.com",
    "vercel.app",
    "netlify.com",
    "netlify.app",
    "supabase.com",
    "supabase.co",
    "fly.io",
    "render.com",
    "railway.app",
    "figma.com",
    "notion.so",
    "notion.site",
    "linear.app",
    "slack.com",
    "slack-edge.com",
    "atlassian.net",
    "medium.com",
    "dev.to",
    "arxiv.org",
    // Social & messaging
    "x.com",
    "twitter.com",
    "twimg.com",
    "t.co",
    "telegram.org",
    "t.me",
    "tdesktop.com",
    "telegra.ph",
    "discord.com",
    "discordapp.com",
    "discordapp.net",
    "discord.gg",
    "discord.media",
    "reddit.com",
    "redd.it",
    "redditmedia.com",
    "redditstatic.com",
    "instagram.com",
    "cdninstagram.com",
    "facebook.com",
    "fbcdn.net",
    "messenger.com",
    "whatsapp.com",
    "whatsapp.net",
    "threads.net",
    "signal.org",
    "line.me",
    "line-scdn.net",
    "pinterest.com",
    "tumblr.com",
    "quora.com",
    "wikipedia.org",
    "wikimedia.org",
    "wikidata.org",
    "bsky.app",
    // Streaming & media
    "netflix.com",
    "nflxvideo.net",
    "nflximg.net",
    "nflxext.com",
    "nflxso.net",
    "spotify.com",
    "scdn.co",
    "pscdn.co",
    "disneyplus.com",
    "disney-plus.net",
    "bamgrid.com",
    "dssott.com",
    "primevideo.com",
    "aiv-cdn.net",
    "hbo.com",
    "hbomax.com",
    "max.com",
    "hulu.com",
    "twitch.tv",
    "ttvnw.net",
    "jtvnw.net",
    "vimeo.com",
    "vimeocdn.com",
    "soundcloud.com",
    "sndcdn.com",
    "crunchyroll.com",
    "pixiv.net",
    "pximg.net",
    "niconico.jp",
    "nicovideo.jp",
    "bahamut.com.tw",
    "gamer.com.tw",
    "dmm.com",
    // Cloud storage, privacy & global productivity
    "dropbox.com",
    "dropboxstatic.com",
    "mega.nz",
    "mega.co.nz",
    "onedrive.live.com",
    "1drv.com",
    "archive.org",
    "duckduckgo.com",
    "proton.me",
    "protonmail.com",
    "bitwarden.com",
    "1password.com",
    "stripe.com",
    "paypal.com",
];

/// Built-in domestic China `DIRECT` domain suffixes (ensures instant direct
/// routing even before an external GeoIP/MMDB database is downloaded).
const BUILTIN_DIRECT_DOMAINS: &[&str] = &[
    // Top-level & major portals
    "cn",
    "baidu.com",
    "bdstatic.com",
    "bdimg.com",
    "baidubce.com",
    "qq.com",
    "gtimg.com",
    "qpic.cn",
    "qlogo.cn",
    "wechat.com",
    "tencent.com",
    "tencent-cloud.net",
    "myqcloud.com",
    "alicdn.com",
    "alibaba.com",
    "alibabacloud.com",
    "aliyun.com",
    "aliyuncs.com",
    "taobao.com",
    "tmall.com",
    "tbcdn.cn",
    "alipay.com",
    "alipayobjects.com",
    "amap.com",
    "autonavi.com",
    "dingtalk.com",
    "163.com",
    "126.com",
    "127.net",
    "netease.com",
    "ydstatic.com",
    "sina.com.cn",
    "sinaimg.cn",
    "weibo.com",
    "weibo.cn",
    "sohu.com",
    "sogou.com",
    "zhihu.com",
    "zhimg.com",
    "douban.com",
    "doubanio.com",
    // Video & live streaming
    "bilibili.com",
    "bilivideo.com",
    "bilivideo.cn",
    "hdslb.com",
    "b23.tv",
    "iqiyi.com",
    "qiyi.com",
    "iqiyipic.com",
    "youku.com",
    "ykimg.com",
    "douyin.com",
    "douyinpic.com",
    "douyinvod.com",
    "bytedance.com",
    "byteimg.com",
    "bytecdn.cn",
    "toutiao.com",
    "ixigua.com",
    "kuaishou.com",
    "yximgs.com",
    "huya.com",
    "douyu.com",
    "douyucdn.cn",
    "acfun.cn",
    "mgtv.com",
    // Commerce, travel & daily services
    "jd.com",
    "360buyimg.com",
    "jdcdn.com",
    "pinduoduo.com",
    "yangkeduo.com",
    "pddpic.com",
    "meituan.com",
    "meituan.net",
    "dianping.com",
    "dpfile.com",
    "ele.me",
    "elemecdn.com",
    "ctrip.com",
    "c-ctrip.com",
    "12306.cn",
    "didiglobal.com",
    "xiaohongshu.com",
    "xhscdn.com",
    "smzdm.com",
    "suning.com",
    "vip.com",
    "sf-express.com",
    "cainiao.com",
    // Domestic dev, cloud, OEM & mirrors
    "gitee.com",
    "gitee.io",
    "csdn.net",
    "csdnimg.cn",
    "cnblogs.com",
    "oschina.net",
    "segmentfault.com",
    "juejin.cn",
    "feishu.cn",
    "feishucdn.com",
    "larkoffice.com",
    "wps.cn",
    "kdocs.cn",
    "mi.com",
    "xiaomi.com",
    "miui.com",
    "huawei.com",
    "hicloud.com",
    "dbankcdn.com",
    "oppo.com",
    "vivo.com",
    "apple.com.cn",
    "icloud.com.cn",
    "cdn-apple.com",
    "aaplimg.com",
    "azure.cn",
    "office365.cn",
    "tuna.tsinghua.edu.cn",
    "ustc.edu.cn",
    // Game downloads & domestic CDNs
    "steamcontent.com",
    "steamserver.net",
    "steamstatic.com",
    "blizzard.cn",
    "wegame.com.cn",
    "mihoyo.com",
    "yuanshen.com",
    "hoyoverse.com",
    "kurogames.com",
];

/// Ad, tracker, and telemetry suffixes blocked with `REJECT` in `PurifyOnly`
/// (and available as a clean L3 purification layer).
const PURIFY_REJECT_SUFFIXES: &[&str] = &[
    "doubleclick.net",
    "googlesyndication.com",
    "googleadservices.com",
    "google-analytics.com",
    "googletagmanager.com",
    "adservice.google.com",
    "pagead2.googlesyndication.com",
    "ads.youtube.com",
    "adnxs.com",
    "adsrvr.org",
    "criteo.com",
    "criteo.net",
    "outbrain.com",
    "taboola.com",
    "scorecardresearch.com",
    "quantserve.com",
    "mixpanel.com",
    "amplitude.com",
    "branch.io",
    "adjust.com",
    "appsflyer.com",
    "app-measurement.com",
    "hotjar.com",
    "tanx.com",
    "mmstat.com",
    "pglstatp-toutiao.com",
    "pangolin-sdk-toutiao.com",
    "e.qq.com",
    "gdt.qq.com",
    "pos.baidu.com",
    "cpro.baidu.com",
    "hm.baidu.com",
    "union.baidu.com",
    "mobads.baidu.com",
    "ads.union.jd.com",
    "miaozhen.com",
    "umeng.com",
    "umengcloud.com",
    "cnzz.com",
    "51.la",
    "growingio.com",
    "sensorsdata.cn",
    "getui.com",
    "jpush.cn",
    "talkingdata.com",
];

/// Transform a profile's rule list according to the selected `XoRulePreset`.
#[must_use]
pub fn apply_preset(mut profile: XoProfileIR, preset: XoRulePreset) -> XoProfileIR {
    let no_resolve_mods = XoRuleModifiers {
        no_resolve: true,
        ..XoRuleModifiers::default()
    };
    let pre_match_mods = XoRuleModifiers {
        pre_matching: true,
        ..XoRuleModifiers::default()
    };

    match preset {
        XoRulePreset::Upstream => profile,
        XoRulePreset::PurifyOnly => {
            let mut rules = Vec::new();
            // L0: Node servers & private CIDRs DIRECT
            push_l0_rules(&mut rules, &profile, no_resolve_mods);
            // L3: Ad/tracker rejection
            for suf in PURIFY_REJECT_SUFFIXES {
                rules.push(XoRuleIR::new(
                    XoRuleMatcher::DomainSuffix {
                        value: (*suf).to_owned(),
                    },
                    "REJECT",
                    pre_match_mods,
                    XoRuleOrigin::Preset,
                    Some(format!("DOMAIN-SUFFIX,{suf},REJECT,pre-matching")),
                ));
            }
            // Final DIRECT
            rules.push(XoRuleIR::new(
                XoRuleMatcher::Final,
                "DIRECT",
                XoRuleModifiers::default(),
                XoRuleOrigin::Preset,
                Some("FINAL,DIRECT".into()),
            ));
            profile.rules = rules;
            profile
        }
        XoRulePreset::Allowlist => {
            let mut rules = Vec::new();
            push_l0_rules(&mut rules, &profile, no_resolve_mods);
            push_calibrated_l1_rules(&mut rules);
            for r in profile.rules {
                if !matches!(r.matcher, XoRuleMatcher::Final) {
                    rules.push(r);
                }
            }
            rules.push(XoRuleIR::new(
                XoRuleMatcher::Final,
                "DIRECT",
                XoRuleModifiers::default(),
                XoRuleOrigin::Preset,
                Some("FINAL,DIRECT".into()),
            ));
            profile.rules = rules;
            profile
        }
        XoRulePreset::BypassCn => {
            let mut out = Vec::new();
            // L0: Proxy server hosts, private CIDRs, NTP/STUN direct
            push_l0_rules(&mut out, &profile, no_resolve_mods);
            // L1: Calibrated proxy allowlist
            push_calibrated_l1_rules(&mut out);

            // Partition upstream rules into L4 (HTTP/MITM), L6 (domain), L7 (IP/Geo/ASN/other), L8 (final)
            let mut l4_http = Vec::new();
            let mut l5_other = Vec::new();
            let mut l6_domains = Vec::new();
            let mut l7_ip = Vec::new();
            let mut has_final = false;
            let mut final_target = "PROXY".to_owned();

            for r in profile.rules {
                if matches!(r.matcher, XoRuleMatcher::Final) {
                    has_final = true;
                    final_target = r.target;
                    continue;
                }
                if r.visibility_scope == xo_core::XoVisibilityScope::MitmOrPlainHttp {
                    l4_http.push(r);
                } else if r.matcher.is_pure_domain() {
                    l6_domains.push(r);
                } else if r.matcher.requires_ip() {
                    l7_ip.push(r);
                } else {
                    l5_other.push(r);
                }
            }

            out.extend(l4_http);
            out.extend(l5_other);
            out.extend(l6_domains);
            // Built-in domestic direct domains (fast offline CN bypass before GeoIP)
            push_builtin_direct_rules(&mut out);
            out.extend(l7_ip);

            // Default GeoIP CN bypass before final fallback if not already present
            out.push(XoRuleIR::new(
                XoRuleMatcher::GeoIp {
                    country: "CN".into(),
                },
                "DIRECT",
                no_resolve_mods,
                XoRuleOrigin::Preset,
                Some("GEOIP,CN,DIRECT,no-resolve".into()),
            ));

            out.push(XoRuleIR::new(
                XoRuleMatcher::Final,
                if has_final { final_target } else { "PROXY".into() },
                XoRuleModifiers::default(),
                XoRuleOrigin::Preset,
                Some("FINAL,PROXY".into()),
            ));
            profile.rules = out;
            profile
        }
    }
}

fn push_l0_rules(out: &mut Vec<XoRuleIR>, profile: &XoProfileIR, no_resolve_mods: XoRuleModifiers) {
    // Self node server bypass (prevents routing loops)
    for node in &profile.proxies {
        let srv = normalize_domain(&node.server);
        if srv.is_empty() {
            continue;
        }
        if let Ok(ip) = srv.parse::<std::net::IpAddr>() {
            out.push(XoRuleIR::new(
                XoRuleMatcher::IpCidr {
                    net: IpNet::from(ip),
                },
                "DIRECT",
                no_resolve_mods,
                XoRuleOrigin::Preset,
                Some(format!("IP-CIDR,{},DIRECT,no-resolve", IpNet::from(ip))),
            ));
        } else {
            out.push(XoRuleIR::new(
                XoRuleMatcher::Domain { value: srv.clone() },
                "DIRECT",
                XoRuleModifiers::default(),
                XoRuleOrigin::Preset,
                Some(format!("DOMAIN,{srv},DIRECT")),
            ));
        }
    }

    for cidr in PRIVATE_CIDRS {
        if let Ok(net) = cidr.parse::<IpNet>() {
            out.push(XoRuleIR::new(
                XoRuleMatcher::IpCidr { net },
                "DIRECT",
                no_resolve_mods,
                XoRuleOrigin::Preset,
                Some(format!("IP-CIDR,{net},DIRECT,no-resolve")),
            ));
        }
    }

    // Local/NTP/captive-portal quick bypass
    for suf in LOCAL_DIRECT_SUFFIXES {
        out.push(XoRuleIR::new(
            XoRuleMatcher::DomainSuffix {
                value: (*suf).to_owned(),
            },
            "DIRECT",
            XoRuleModifiers::default(),
            XoRuleOrigin::Preset,
            Some(format!("DOMAIN-SUFFIX,{suf},DIRECT")),
        ));
    }
}

fn push_calibrated_l1_rules(out: &mut Vec<XoRuleIR>) {
    for dom in CALIBRATED_PROXY_DOMAINS {
        out.push(XoRuleIR::new(
            XoRuleMatcher::DomainSuffix {
                value: (*dom).to_owned(),
            },
            "PROXY",
            XoRuleModifiers::default(),
            XoRuleOrigin::Preset,
            Some(format!("DOMAIN-SUFFIX,{dom},PROXY")),
        ));
    }
}

fn push_builtin_direct_rules(out: &mut Vec<XoRuleIR>) {
    for dom in BUILTIN_DIRECT_DOMAINS {
        out.push(XoRuleIR::new(
            XoRuleMatcher::DomainSuffix {
                value: (*dom).to_owned(),
            },
            "DIRECT",
            XoRuleModifiers::default(),
            XoRuleOrigin::Preset,
            Some(format!("DOMAIN-SUFFIX,{dom},DIRECT")),
        ));
    }
}
