/* ============================================================
   "김노무사의 1분 노동법" 칸 (2026-12-01 적용, 재생목록 방식)
   GET /api/shorts?limit=12 → { count, items:[{id, title, date, thumb}] }
   · 유튜브 공개 RSS(키 불필요)를 서버가 받아 1시간 메모리 캐시 → 화면이 이 API로 받아 그림
   · RSS 실패 시 마지막 성공 결과, 그것도 없으면 빈 목록(200) — 블로그(/api/blog-posts)와 같은 방식
   · v2: 재생목록 "1분 노동법"(PLDbtxHVVdBNo)의 RSS를 그대로 씀. 대표가 재생목록에 넣은 영상 = 홈페이지에 나오는 영상.
     낱말 거르기는 꺼 둠(keywordFilter: true로 켜면 재생목록 안에서도 노무 낱말로 한 번 더 거름).
     재생목록을 비우면(playlistId: '') 예전처럼 채널 RSS + 낱말 거르기
   적용 때: 저장소에 이 파일을 두고 server.js에서
     import { mountShorts } from './shorts.js';
     mountShorts(app, { fx, ipLimit });          // 블로그 API 바로 아래에
   ============================================================ */

// ---- 바꿀 수 있는 설정 (여기만 고치면 됨) ----
export const SHORTS_SOURCE = {
  channelId: 'UCd4PgoVF9wJHWmPzbWGp-fA',
  playlistId: 'PLDbtxHVVdBNo',   // 재생목록 "1분 노동법" (2026-12-01 채널 재생목록 페이지에서 확인). 비우면 채널 RSS + 낱말 거르기
  keywordFilter: false,          // 재생목록 모드에서도 낱말로 거를지 (기본 끔 — 대표가 고른 목록을 그대로 믿음)
};
// 이 모드에서 낱말 거르기를 하는지 (재생목록이 없으면 항상 거름: 채널에는 개인 영상이 섞여 있음)
export const shortsUseFilter = () => !SHORTS_SOURCE.playlistId || !!SHORTS_SOURCE.keywordFilter;
// 화면 이름표(메뉴·칸 제목)는 index.html 맨 아래 SHORTS_LABEL 한 곳에서 바꾼다
// 노무 낱말: 제목이나 설명에 하나라도 있으면 넣는다 (낱말 거르기를 켤 때만 쓰임)
export const SHORTS_KEYWORDS = ['노동', '노무', '근로', '해고', '임금', '퇴직', '연차', '산재', '산업재해', '난청',
  '괴롭힘', '실업급여', '최저임금', '구제신청', '직업병', '업무상', '4대보험', '휴업', '수당', '징계', '육아휴직', '노동위원회'];
export const SHORTS_FORCE_IN = [];    // 낱말이 없어도 넣을 영상 ID (예: 제목이 날짜뿐인 노무 영상)
export const SHORTS_FORCE_OUT = [];   // 낱말이 있어도 뺄 영상 ID

const SHORTS_CACHE_MS = 60 * 60 * 1000;   // 1시간
const SHORTS_FAIL_WAIT_MS = 5 * 60 * 1000;

const xmlText = (s) => String(s ?? '')
  .replace(/^\s*<!\[CDATA\[([\s\S]*?)\]\]>\s*$/, '$1')
  .replace(/&(lt|gt|quot|apos|#39|amp);/g, (m, k) => ({ lt: '<', gt: '>', quot: '"', apos: "'", '#39': "'", amp: '&' }[k]))
  .replace(/&#(\d+);/g, (m, n) => { const c = Number(n); return c > 31 && c < 0x110000 ? String.fromCodePoint(c) : ' '; });
const tagOf = (xml, tag) => { const m = xml.match(new RegExp(`<${tag}[^>]*>([\\s\\S]*?)</${tag}>`)); return m ? m[1] : ''; };

export function isLaborVideo(title, desc, id) {
  if (SHORTS_FORCE_OUT.includes(id)) return false;
  if (SHORTS_FORCE_IN.includes(id)) return true;
  const text = `${title} ${desc}`;
  return SHORTS_KEYWORDS.some(k => text.includes(k));
}

// RSS 한 통 → 화면용 목록. filter=false면 거르지 않음(재생목록 모드)
export function parseShortsRss(xml, { filter = true } = {}) {
  const out = [];
  for (const m of xml.matchAll(/<entry>([\s\S]*?)<\/entry>/g)) {
    const it = m[1];
    const id = (tagOf(it, 'yt:videoId').match(/^[\w-]{11}$/) || [])[0];
    if (!id) continue;
    const rawTitle = xmlText(tagOf(it, 'title')).replace(/\s+/g, ' ').trim();
    const desc = xmlText(tagOf(it, 'media:description'));
    const link = (it.match(/<link[^>]*href="([^"]+)"/) || [])[1] || '';
    if (!/^https:\/\/www\.youtube\.com\/shorts\//.test(link)) continue;   // 쇼츠만 (가로 영상은 정사각형 자르기에 맞지 않음)
    if (SHORTS_FORCE_OUT.includes(id)) continue;                          // 빼기 목록은 어느 모드에서나
    if (filter && !isLaborVideo(rawTitle, desc, id)) continue;
    const title = rawTitle.replace(/\s*#[^\s#]+/g, '').trim().slice(0, 120) || rawTitle.slice(0, 120);   // 해시태그는 화면에서 뺌
    const t = Date.parse(xmlText(tagOf(it, 'published')));
    const date = Number.isFinite(t) ? new Date(t + 9 * 3600 * 1000).toISOString().slice(0, 10) : '';   // 한국 날짜
    out.push({ id, title, date, thumb: `https://i.ytimg.com/vi/${id}/oar2.jpg` });   // 세로(9:16) 썸네일
  }
  return out;
}

export function shortsFeedUrl() {
  return SHORTS_SOURCE.playlistId
    ? `https://www.youtube.com/feeds/videos.xml?playlist_id=${encodeURIComponent(SHORTS_SOURCE.playlistId)}`
    : `https://www.youtube.com/feeds/videos.xml?channel_id=${encodeURIComponent(SHORTS_SOURCE.channelId)}`;
}

export function mountShorts(app, { fx, ipLimit }) {
  let cache = { at: 0, items: [] };
  let loading = null;
  let failAt = 0;

  async function load() {
    const r = await fx(shortsFeedUrl(), { headers: { 'user-agent': 'Mozilla/5.0 (jongno-labor homepage)' } }, 5000);
    if (!r.ok) throw new Error(`RSS HTTP ${r.status}`);
    const xml = await r.text();
    if (xml.length > 2 * 1024 * 1024) throw new Error('RSS 크기 초과');
    const items = parseShortsRss(xml, { filter: shortsUseFilter() });
    cache = { at: Date.now(), items };   // 0건이어도 성공으로 저장 (노무 영상이 잠시 없을 수 있음)
    return items;
  }

  app.get('/api/shorts', ipLimit('sh', 300), async (req, res) => {
    const limit = Math.max(1, Math.min(parseInt(req.query.limit, 10) || 12, 15));   // RSS는 최근 15개까지만 줌
    const send = (items, extra = {}) => res.json({ count: Math.min(limit, items.length), items: items.slice(0, limit), ...extra });
    if (cache.at && Date.now() - cache.at < SHORTS_CACHE_MS) return send(cache.items, { cached: true });
    if (Date.now() - failAt < SHORTS_FAIL_WAIT_MS) return send(cache.items, { stale: true });
    try {
      if (!loading) loading = load().finally(() => { loading = null; });
      send(await loading);
    } catch (e) {
      failAt = Date.now();
      console.error('쇼츠 RSS 조회 실패:', e.message);
      send(cache.items, { stale: true });
    }
  });
}
