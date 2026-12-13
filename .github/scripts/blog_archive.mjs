// 네이버 블로그 글 목록 누적 — .github/workflows/blog-archive.yml 이 blog-archive 가지에서 실행 (2026-12-13)
// - RSS(최근 50개)를 받아 기존 blog_archive.json 과 글 번호(logNo) 기준으로 합친다. 새 글은 더하고, 제목·그림·분류·날짜가 바뀌면 고친다.
// - RSS에서 빠진 글(50개 밖으로 밀린 글)은 그대로 남긴다. 본문은 저장하지 않는다(제목·주소·날짜·그림 주소·분류만).
// - "사는 이야기"도 분류(category)와 함께 저장하고, 홈페이지 서버(server.js 5-2)가 보여 줄 때 거른다.
// - 바뀐 것이 없으면 파일을 다시 쓰지 않는다(그래야 커밋이 생기지 않음). 로그에는 건수만 찍는다.
// 사용: node blog_archive.mjs <blog_archive.json 경로>
//   시험용: BLOG_RSS_FILE=<RSS xml 파일> 이면 인터넷 대신 그 파일을 읽는다.
import { readFile, writeFile } from 'node:fs/promises';
import { existsSync } from 'node:fs';

const BLOG_ID = 'crydia';
const RSS_URL = `https://rss.blog.naver.com/${BLOG_ID}.xml`;
const MAX_ITEMS = 5000;   // 누적 상한(안전장치). 넘으면 오래된 글부터 뺀다

const out = process.argv[2];
if (!out) { console.error('사용법: node blog_archive.mjs <blog_archive.json>'); process.exit(2); }

const text = (s) => String(s ?? '')
  .replace(/^\s*<!\[CDATA\[([\s\S]*?)\]\]>\s*$/, '$1')
  .replace(/<[^>]*>/g, ' ')
  .replace(/&(lt|gt|quot|apos|#39|nbsp|amp);/g, (m, k) => ({ lt: '<', gt: '>', quot: '"', apos: "'", '#39': "'", nbsp: ' ', amp: '&' }[k]))
  .replace(/&#(\d+);/g, (m, n) => { const c = Number(n); return c > 31 && c < 0x110000 ? String.fromCodePoint(c) : ' '; })
  .replace(/\s+/g, ' ').trim();
const tag = (xml, t) => { const m = xml.match(new RegExp(`<${t}>([\\s\\S]*?)</${t}>`)); return m ? m[1] : ''; };

// server.js parseBlogRss 와 같은 규칙(제외 분류를 거르지 않는 것만 다름)
function parseRss(xml) {
  const items = [];
  for (const m of xml.matchAll(/<item>([\s\S]*?)<\/item>/g)) {
    const it = m[1];
    const category = text(tag(it, 'category')).slice(0, 50);
    const title = text(tag(it, 'title')).slice(0, 200);
    const rawLink = text(tag(it, 'link')) || text(tag(it, 'guid'));
    const lm = rawLink.match(new RegExp(`^https://blog\\.naver\\.com/${BLOG_ID}/(\\d{6,15})(?:[?#/]|$)`));
    if (!title || !lm) continue;
    const desc = tag(it, 'description');
    const im = desc.match(/<img\s[^>]*src="(https:\/\/[A-Za-z0-9.-]+\.(?:pstatic|naver)\.net\/[^"\s<>]+)"/i);
    const thumb = im ? im[1].replace(/&amp;/g, '&').replace(/([?&]type=)[A-Za-z0-9_]+/, '$1w3') : '';
    const t = Date.parse(text(tag(it, 'pubDate')));
    const date = Number.isFinite(t) ? new Date(t + 9 * 3600 * 1000).toISOString().slice(0, 10) : '';
    items.push({ logNo: lm[1], title, link: `https://blog.naver.com/${BLOG_ID}/${lm[1]}`, date, thumb, category });
  }
  return items;
}

// 최신순: 날짜 내림차순, 같으면 글 번호 내림차순(네이버 글 번호는 나중 글이 큼)
const byNewest = (a, b) => (b.date || '').localeCompare(a.date || '')
  || (b.logNo.length - a.logNo.length) || b.logNo.localeCompare(a.logNo);

async function getRss() {
  if (process.env.BLOG_RSS_FILE) return readFile(process.env.BLOG_RSS_FILE, 'utf8');
  const r = await fetch(RSS_URL, { headers: { 'user-agent': 'Mozilla/5.0 (jongno-labor blog-archive)' }, signal: AbortSignal.timeout(20000) });
  if (!r.ok) throw new Error(`RSS HTTP ${r.status}`);
  const xml = await r.text();
  if (xml.length > 3 * 1024 * 1024) throw new Error('RSS 크기 초과');
  return xml;
}

async function main() {
  const rss = parseRss(await getRss());
  if (!rss.length) throw new Error('RSS 글 0건 — 기존 목록을 그대로 둡니다');

  let old = [];
  if (existsSync(out)) {
    const j = JSON.parse((await readFile(out, 'utf8')).replace(/^﻿/, ''));   // 깨진 파일이면 여기서 멈춤(덮어쓰지 않음)
    if (!j || !Array.isArray(j.items)) throw new Error('기존 blog_archive.json 형식이 다릅니다 — 덮어쓰지 않습니다');
    old = j.items.filter(p => p && /^\d{6,15}$/.test(String(p.logNo)));
  }

  const map = new Map(old.map(p => [String(p.logNo), { ...p, logNo: String(p.logNo) }]));
  let added = 0, updated = 0;
  for (const p of rss) {
    const prev = map.get(p.logNo);
    if (!prev) { map.set(p.logNo, p); added++; continue; }
    const next = { ...prev, title: p.title, link: p.link, date: p.date || prev.date, thumb: p.thumb || prev.thumb, category: p.category };
    if (JSON.stringify(next) !== JSON.stringify(prev)) { map.set(p.logNo, next); updated++; }
  }
  const items = [...map.values()].sort(byNewest).slice(0, MAX_ITEMS);
  const fields = (p) => ({ logNo: p.logNo, title: p.title, link: p.link, date: p.date || '', thumb: p.thumb || '', category: p.category || '' });
  const clean = items.map(fields);

  const before = JSON.stringify(old.map(fields).sort(byNewest));
  const changed = before !== JSON.stringify(clean);
  console.log(`RSS ${rss.length}건, 기존 ${old.length}건, 새 글 ${added}건, 고친 글 ${updated}건, 합계 ${clean.length}건`);
  if (!changed) { console.log('바뀐 것 없음 — 파일을 다시 쓰지 않습니다'); return; }
  const doc = { source: RSS_URL, updated: new Date().toISOString(), count: clean.length, items: clean };
  await writeFile(out, JSON.stringify(doc, null, 1) + '\n', 'utf8');
  console.log('blog_archive.json 저장');
}

main().catch(e => { console.error('실패:', e.message); process.exit(1); });
