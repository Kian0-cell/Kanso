import { useEffect, useState } from 'react';

export interface ReleaseInfo {
  version: string;
  publishedAt: string;
  htmlUrl: string;
  winSetupUrl: string;
  winPortableUrl: string;
  iosIpaUrl: string;
  winSetupSize: string;
  winPortableSize: string;
  iosIpaSize: string;
  loaded: boolean;
}

const FALLBACK_URL = 'https://github.com/Kian0-cell/Kanso/releases/latest';

const INITIAL_RELEASE: ReleaseInfo = {
  version: 'v0.1.35',
  publishedAt: '',
  htmlUrl: FALLBACK_URL,
  winSetupUrl: FALLBACK_URL,
  winPortableUrl: FALLBACK_URL,
  iosIpaUrl: FALLBACK_URL,
  winSetupSize: 'Setup .exe',
  winPortableSize: 'Portable .zip',
  iosIpaSize: 'Unsigned .ipa',
  loaded: false,
};

function formatBytes(bytes?: number): string {
  if (!bytes || bytes <= 0) return '';
  const mb = bytes / (1024 * 1024);
  return `${mb.toFixed(1)} MB`;
}

export function useGitHubRelease(): ReleaseInfo {
  const [release, setRelease] = useState<ReleaseInfo>(INITIAL_RELEASE);

  useEffect(() => {
    let active = true;
    fetch('https://api.github.com/repos/Kian0-cell/Kanso/releases/latest')
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (!active || !data) return;
        const next: ReleaseInfo = {
          ...INITIAL_RELEASE,
          version: typeof data.tag_name === 'string' && data.tag_name ? data.tag_name : INITIAL_RELEASE.version,
          publishedAt: typeof data.published_at === 'string' ? data.published_at.slice(0, 10) : '',
          htmlUrl: typeof data.html_url === 'string' ? data.html_url : FALLBACK_URL,
          loaded: true,
        };

        if (Array.isArray(data.assets)) {
          for (const asset of data.assets) {
            if (!asset || typeof asset.name !== 'string' || typeof asset.browser_download_url !== 'string') continue;
            if (asset.name === 'Kanso-Windows-x64-Setup.exe') {
              next.winSetupUrl = asset.browser_download_url;
              next.winSetupSize = formatBytes(asset.size) || next.winSetupSize;
            } else if (asset.name === 'Kanso-Windows-x64-Portable.zip') {
              next.winPortableUrl = asset.browser_download_url;
              next.winPortableSize = formatBytes(asset.size) || next.winPortableSize;
            } else if (asset.name === 'Kanso-iOS-unsigned.ipa') {
              next.iosIpaUrl = asset.browser_download_url;
              next.iosIpaSize = formatBytes(asset.size) || next.iosIpaSize;
            }
          }
        }
        setRelease(next);
      })
      .catch(() => {
        // Keep clean fallback state
      });

    return () => {
      active = false;
    };
  }, []);

  return release;
}
