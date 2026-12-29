use adblock::lists::{FilterSet, ParseOptions};
use adblock::request::Request;
use adblock::Engine;
use serde::Serialize;
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::RwLock;
use url::Url;

const BUILTIN_ADBLOCK_RULES: &str = r#"
! Kuro Browser Built-in Network Rules (EasyList + EasyPrivacy + YouTube + RU-AdList core)
||doubleclick.net^
||googlesyndication.com^
||googleadservices.com^
||adservice.google.com^
||adservice.google.ru^
||pagead2.googlesyndication.com^
||tpc.googlesyndication.com^
||ade.googlesyndication.com^
||google-analytics.com^
||ssl.google-analytics.com^
||googletagmanager.com^
||googletagservices.com^
||fundingchoicesmessages.google.com^
||ads.youtube.com^
||youtube.com/api/stats/ads^
||youtube.com/pagead/^
||youtube.com/ptracking^
||youtube.com/get_midroll_info^
||youtube.com/youtubei/v1/log_event^
||youtube.com/pcs/activeview^
||an.yandex.ru^
||yabs.yandex.ru^
||mc.yandex.ru^
||mc.yandex.com^
||ads.adfox.ru^
||banners.adfox.ru^
||adfox.yandex.ru^
||top-fwz1.mail.ru^
||ad.mail.ru^
||r.mail.ru^
||target.my.com^
||vk.com/rtrg^
||amazon-adsystem.com^
||aax.amazon-adsystem.com^
||taboola.com^
||trc.taboola.com^
||outbrain.com^
||widgets.outbrain.com^
||criteo.com^
||criteo.net^
||adnxs.com^
||ib.adnxs.com^
||rubiconproject.com^
||pubmatic.com^
||openx.net^
||casalemedia.com^
||indexww.com^
||advertising.com^
||scorecardresearch.com^
||quantserve.com^
||moatads.com^
||doubleverify.com^
||adsafeprotected.com^
||hotjar.com^
||static.hotjar.com^
||clarity.ms^
||mixpanel.com^
||api.mixpanel.com^
||amplitude.com^
||api.segment.io^
||cdn.segment.com^
||connect.facebook.net/signals/^
||facebook.com/tr/^
||ads-twitter.com^
||static.ads-twitter.com^
||analytics.twitter.com^
||analytics.tiktok.com^
||ads.tiktok.com^
||events.redditmedia.com^
||alb.reddit.com^
||popads.net^
||popcash.net^
||propellerads.com^
||mgid.com^
||revcontent.com^
||exoclick.com^
||adsterra.com^
||highperformanceformat.com^
||onclickalgo.com^
||pushnami.com^
||onesignal.com^
||chartbeat.com^
||chartbeat.net^
||bam.nr-data.net^
||js-agent.newrelic.com^
||branch.io^
||app.adjust.com^
||appsflyer.com^
||sentry.io/api/^
||bugsnag.com^
||fullstory.com^
||mouseflow.com^
||crazyegg.com^
||adroll.com^
||sharethrough.com^
||spotxchange.com^
||teads.tv^
||smartadserver.com^
||bidswitch.net^
||rlcdn.com^
||bluekai.com^
||krxd.net^
||demdex.net^
||omtrdc.net^
||2mdn.net^
||imasdk.googleapis.com^
/pagead/js/adsbygoogle.js
/pagead/lvz?
/adserver/
/ad_banner/
/sponsored_ads/
! Essential exceptions so auth & video playback never break
@@||accounts.google.com^
@@||accounts.youtube.com^
@@||myaccount.google.com^
@@||ssl.gstatic.com^
@@||apis.google.com^
@@||googlevideo.com^
@@||ytimg.com^
@@||ggpht.com^
@@||jnn-pa.googleapis.com^
@@||twitch.tv^
@@||ttvnw.net^
@@||github.com^
@@||githubusercontent.com^
"#;

pub const YOUTUBE_COSMETIC_SCRIPT: &str = r#"(function () {
  if (window.__kuroYtCosmeticInit) return;
  window.__kuroYtCosmeticInit = true;
  if (!/(^|\.)youtube\.com$/i.test(window.location.hostname)) return;

  const STYLE_ID = 'kuro-yt-adblock-css';
  const CSS = `
    #player-ads,
    #masthead-ad,
    ytd-ad-slot-renderer,
    ytd-in-feed-ad-layout-renderer,
    ytd-banner-promo-renderer,
    ytd-statement-banner-renderer,
    ytd-promoted-sparkles-web-renderer,
    ytd-promoted-video-renderer,
    ytd-display-ad-renderer,
    ytd-companion-slot-renderer,
    ytd-action-companion-ad-renderer,
    ytd-merch-shelf-renderer,
    ytd-engagement-panel-section-list-renderer[target-id="engagement-panel-ads"],
    .ytp-ad-overlay-container,
    .ytp-ad-message-container,
    .ytp-ad-text-overlay,
    .ytp-featured-product,
    .ytd-player-legacy-desktop-watch-ads-renderer {
      display: none !important;
    }
  `;

  function ensureStyle() {
    if (document.getElementById(STYLE_ID)) return;
    const style = document.createElement('style');
    style.id = STYLE_ID;
    style.textContent = CSS;
    (document.head || document.documentElement).appendChild(style);
  }

  let mutedForAd = false;
  let observedPlayer = null;
  let playerObs = null;
  let adTimer = null;
  window.__kuroAdblockActive = true;

  function handlePlayerAds() {
    if (!window.__kuroAdblockActive) return;
    if (document.hidden) return;
    if (window.__kuroMinimized && window.__kuroBlockAutoPlayWhileMin) return;
    // Never run #movie_player ad-fast-forward on YouTube Shorts (/shorts/...) — avoids touching Shorts reels
    if (/^\/shorts(\/|$)/i.test(window.location.pathname || '')) return;

    const player = document.getElementById('movie_player');
    if (!player) return;

    if (player !== observedPlayer) {
      if (playerObs) playerObs.disconnect();
      observedPlayer = player;
      // Scope observer strictly to #movie_player class changes (NOT documentElement subtree!) -> zero YouTube UI lag
      playerObs = new MutationObserver(() => handlePlayerAds());
      playerObs.observe(player, { attributes: true, attributeFilter: ['class'] });
    }

    const isAdShowing = player.classList.contains('ad-showing') || player.classList.contains('ad-interrupting');
    if (!isAdShowing) {
      if (mutedForAd) {
        const video = player.querySelector('video.html5-main-video');
        if (video) video.muted = false;
        mutedForAd = false;
      }
      return;
    }

    const skipBtn = player.querySelector(
      '.ytp-skip-ad-button, .ytp-ad-skip-button-modern, .ytp-ad-skip-button, .ytp-ad-skip-button-slot button'
    );
    if (skipBtn && skipBtn.offsetParent !== null && typeof skipBtn.click === 'function') {
      skipBtn.click();
    }
    const video = player.querySelector('video.html5-main-video');
    if (video && !video.paused) {
      if (!video.muted) {
        video.muted = true;
        mutedForAd = true;
      }
      if (Number.isFinite(video.duration) && video.duration > 0 && video.currentTime < video.duration - 0.15) {
        try { video.currentTime = video.duration; } catch (_) {}
      }
    }
  }

  window.__kuroSetAdblockActive = function (enabled) {
    const next = Boolean(enabled);
    window.__kuroAdblockActive = next;
    if (!next) {
      if (adTimer) { clearInterval(adTimer); adTimer = null; }
      if (playerObs) { playerObs.disconnect(); playerObs = null; observedPlayer = null; }
      const st = document.getElementById(STYLE_ID);
      if (st) st.remove();
    } else {
      ensureStyle();
      handlePlayerAds();
      if (!adTimer) adTimer = setInterval(handlePlayerAds, 1200);
    }
  };

  function boot() {
    if (!window.__kuroAdblockActive) return;
    ensureStyle();
    handlePlayerAds();
    window.addEventListener('yt-navigate-finish', () => setTimeout(handlePlayerAds, 250), { passive: true });
    if (!adTimer) adTimer = setInterval(handlePlayerAds, 1200);
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', boot, { once: true });
  } else {
    boot();
  }
})();"#;

#[derive(Serialize, Clone)]
pub struct AdblockStatus {
    pub enabled: bool,
    pub blocked_total: u64,
    pub whitelist: Vec<String>,
}

pub struct AdblockManager {
    enabled: AtomicBool,
    blocked_total: AtomicU64,
    whitelist: RwLock<HashSet<String>>,
    engine: Engine,
}

impl AdblockManager {
    pub fn new(enabled: bool, initial_whitelist: Vec<String>) -> Self {
        let mut filter_set = FilterSet::new(false);
        filter_set.add_filter_list(BUILTIN_ADBLOCK_RULES.to_string(), ParseOptions::default());
        let engine = Engine::new_with_filter_set(filter_set);

        let wl: HashSet<String> = initial_whitelist
            .into_iter()
            .map(|d| normalize_domain(&d))
            .filter(|d| !d.is_empty())
            .collect();

        Self {
            enabled: AtomicBool::new(enabled),
            blocked_total: AtomicU64::new(0),
            whitelist: RwLock::new(wl),
            engine,
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    pub fn set_enabled(&self, on: bool) {
        self.enabled.store(on, Ordering::Relaxed);
    }

    pub fn blocked_total(&self) -> u64 {
        self.blocked_total.load(Ordering::Relaxed)
    }

    pub fn status(&self) -> AdblockStatus {
        let mut wl: Vec<String> = self
            .whitelist
            .read()
            .map(|s| s.iter().cloned().collect())
            .unwrap_or_default();
        wl.sort();
        AdblockStatus {
            enabled: self.is_enabled(),
            blocked_total: self.blocked_total(),
            whitelist: wl,
        }
    }

    pub fn toggle_domain_whitelist(&self, domain_or_url: &str) -> (bool, Vec<String>) {
        let dom = normalize_domain(domain_or_url);
        if dom.is_empty() {
            return (false, self.status().whitelist);
        }
        let mut whitelisted = false;
        if let Ok(mut guard) = self.whitelist.write() {
            if guard.contains(&dom) {
                guard.remove(&dom);
                whitelisted = false;
            } else {
                guard.insert(dom);
                whitelisted = true;
            }
        }
        (whitelisted, self.status().whitelist)
    }

    pub fn is_domain_whitelisted(&self, source_url: &str) -> bool {
        let Ok(guard) = self.whitelist.read() else {
            return false;
        };
        if guard.is_empty() {
            return false;
        }
        let dom = normalize_domain(source_url);
        if dom.is_empty() {
            return false;
        }
        guard.contains(&dom)
    }

    pub fn should_block(&self, req_url: &str, source_url: &str, resource_type: &str) -> bool {
        if !self.is_enabled() {
            return false;
        }
        if resource_type == "document"
            || req_url.starts_with("tauri:")
            || req_url.starts_with("data:")
            || req_url.starts_with("blob:")
            || req_url.starts_with("about:")
        {
            return false;
        }
        if self.is_domain_whitelisted(source_url) || is_auth_url(source_url) || is_auth_url(req_url) {
            return false;
        }

        let effective_source = if source_url.starts_with("http") {
            source_url
        } else {
            req_url
        };

        let Ok(request) = Request::new(req_url, effective_source, resource_type, "GET") else {
            return false;
        };

        let res = self.engine.check_network_request(&request);
        if res.should_block() {
            self.blocked_total.fetch_add(1, Ordering::Relaxed);
            true
        } else {
            false
        }
    }
}

pub fn is_auth_url(raw: &str) -> bool {
    // Zero-allocation fast path: skip Url::parse for 95%+ of requests
    if !(raw.contains("google")
        || raw.contains("youtube")
        || raw.contains("microsoftonline")
        || raw.contains("apple")
        || raw.contains("telegram")
        || raw.contains("GOOGLE")
        || raw.contains("YOUTUBE"))
    {
        return false;
    }
    let dom = normalize_domain(raw);
    dom == "accounts.google.com"
        || dom.ends_with(".accounts.google.com")
        || dom == "myaccount.google.com"
        || dom == "accounts.youtube.com"
        || dom == "login.microsoftonline.com"
        || dom == "appleid.apple.com"
        || dom == "oauth.telegram.org"
}

pub fn normalize_domain(raw: &str) -> String {
    let trimmed = raw.trim().to_lowercase();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Ok(u) = Url::parse(&trimmed) {
        if let Some(h) = u.host_str() {
            return h.trim_start_matches("www.").to_string();
        }
    }
    trimmed
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or("")
        .trim_start_matches("www.")
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_ads_and_respects_whitelist_and_exceptions() {
        let ab = AdblockManager::new(true, vec![]);
        assert!(ab.should_block(
            "https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js",
            "https://example.com/news",
            "script"
        ));
        assert!(ab.should_block(
            "https://mc.yandex.ru/metrika/tag.js",
            "https://habr.com/ru/feed/",
            "script"
        ));
        assert!(!ab.should_block(
            "https://rr1---sn.googlevideo.com/videoplayback?id=1",
            "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
            "media"
        ));
        assert!(!ab.should_block(
            "https://doubleclick.net/page",
            "https://doubleclick.net/page",
            "document"
        ));
        assert!(!ab.should_block(
            "https://www.google-analytics.com/analytics.js",
            "https://accounts.google.com/v3/signin/identifier",
            "script"
        ));

        ab.toggle_domain_whitelist("https://example.com/news");
        assert!(!ab.should_block(
            "https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js",
            "https://example.com/news",
            "script"
        ));
    }

    #[test]
    fn fast_paths_bypass_data_blob_and_preserve_youtube_scoped_observer() {
        let ab = AdblockManager::new(true, vec![]);
        assert!(!ab.should_block("data:image/png;base64,AAA", "https://example.com", "image"));
        assert!(!ab.should_block("blob:https://youtube.com/123", "https://youtube.com", "media"));
        assert!(YOUTUBE_COSMETIC_SCRIPT.contains("getElementById('movie_player')"));
        assert!(!YOUTUBE_COSMETIC_SCRIPT.contains("obs.observe(document.documentElement"));
    }
}
