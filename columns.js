/**
 * 이슈·칼럼 고유 주소 (/column, /column/글번호) + 첫 화면 원본 HTML의 최신 칼럼 + sitemap.xml
 * ------------------------------------------------------------
 *  · /column 이 하나뿐인 이슈·칼럼 목록이다(옛 #blog 는 이리로 보냄). 요약이 있는 글은 /column/글번호, 없는 글은 /#blog/글번호(전문 화면).
 *  · 글꼴·헤더·메뉴·꼬리말·1분 노동법 칸은 public/index.html 의 <style> 과 <!--[공용 …]--> 구간을 그대로 가져다 쓴다(고칠 곳은 index.html 한 곳).
 *  · 블로그 전문은 원본 HTML에 넣지 않는다(블로그와 같은 글이 두 주소에 생기지 않게). 누르면 public/column.js 가 /api/blog-post 로 불러온다.
 *  · 네이버 블로그로 보내는 링크·문구는 두지 않는다(2026-12-24 대표 결정). 원고의 source_url 과 목록의 link 는 글번호를 맞추는 데만 쓰고 화면에 내보내지 않는다.
 *  · 검색·AI 로봇이 자바스크립트를 실행하지 않아도 내용을 읽을 수 있게, 서버가 완성된 HTML로 답한다.
 *  · 원고는 columns/글번호.json 한 편에 한 파일. 서버가 켜질 때 한 번 읽는다(새 원고 = 파일 추가 후 배포).
 *  · 공개 조건: publish:true + reviewed_on(감사 마친 날) + approved_on(대표 확인일) + 검사 통과. 하나라도 없으면 404.
 *  · 이 저장소는 누구나 볼 수 있으므로 내부 메모(note, law_checked)는 원고 파일에 넣지 않는다(있으면 공개하지 않음).
 *  · COLUMN_PREVIEW=1 은 시안 확인용(로컬 전용): 공개 전 원고도 보여 주되 noindex 를 붙인다. 배포 설정에는 넣지 않는다.
 */
import { createHash } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';

const DIR = new URL('./columns/', import.meta.url);
const INDEX_FILE = new URL('./public/index.html', import.meta.url);
const HERO_SLOT = ' hidden><!--SSR:HERO-COLUMNS--></div>';   // public/index.html #heroBlog 의 빈자리
const HERO_COUNT = 8;            // 첫 화면 띠 글 수 (index.html 의 HERO_COUNT 와 같게)
const NOS_SLOT = '<!--SSR:COLUMN-NOS-->';                    // public/index.html <head> 의 빈자리 (요약이 있는 글번호)
const PAGE = 16;                 // 목록에서 처음 보이는 수 (public/column.js 의 PAGE 와 같게)
const HOME_EDITED = '2026-12-24';   // 첫 화면 문구를 마지막으로 고친 날 (고칠 때 함께 바꿈)

const SITE_NAME = '노무법인 종로 강남지사';
const NAVER_BOOK = 'https://map.naver.com/p/entry/place/2008178814?placePath=%2Fticket';
const DISCLAIMER = '※ 이 글은 일반적인 정보 제공을 위한 것이며 특정 사건에 대한 법률 판단이나 결과를 보장하지 않습니다. 구체적인 사정에 따라 결론이 달라질 수 있습니다.';

export const esc = (s) => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
// <script> 안에 넣는 JSON: </script> 로 빠져나가지 못하게 꺾쇠·& 를 유니코드 표기로 바꾼다
const jsonLd = (o) => `<script type="application/ld+json">${JSON.stringify(o).replace(/[<>&\u2028\u2029]/g, c => '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0'))}</script>`;
const dot = (d) => String(d || '').replace(/-/g, '.');
const isDate = (d) => /^\d{4}-\d{2}-\d{2}$/.test(d || '') && !Number.isNaN(Date.parse(d)) && new Date(d).toISOString().slice(0, 10) === d;
const isText = (s) => typeof s === 'string' && s.trim() !== '';

/* 원고 검사 — 문제 목록을 돌려준다(빈 배열이면 통과) */
export function checkColumn(c, fileNo) {
  const bad = [];
  if (!c || typeof c !== 'object' || Array.isArray(c)) return ['형식이 다름'];
  if (!/^\d{6,15}$/.test(c.logNo || '')) bad.push('글번호 형식');
  if (fileNo && c.logNo !== fileNo) bad.push('파일 이름과 글번호가 다름');
  if (c.source_url !== `https://blog.naver.com/crydia/${c.logNo}`) bad.push('블로그 원문 주소');
  for (const k of ['title', 'category', 'description', 'summary']) if (!isText(c[k])) bad.push(`${k} 없음`);
  for (const k of ['date', 'published', 'updated', 'law_checked_on']) if (!isDate(c[k])) bad.push(`${k} 날짜`);
  if (isDate(c.published) && isDate(c.updated) && c.updated < c.published) bad.push('updated 가 published 보다 앞섬');
  if (!Array.isArray(c.qa) || !c.qa.length || !c.qa.every(x => x && isText(x.q) && isText(x.a))) bad.push('핵심 문답');
  if (!Array.isArray(c.basis) || !c.basis.length || !c.basis.every(isText)) bad.push('근거');
  for (const k of ['note', 'law_checked']) if (k in c) bad.push(`내부 메모(${k})가 들어 있음`);
  if (/확인\s*필요/.test(JSON.stringify(c))) bad.push('“확인 필요”가 남아 있음');
  return bad;
}

function loadColumns(preview) {
  let files = [];
  try { files = readdirSync(DIR).filter(f => /^\d{6,15}\.json$/.test(f)); } catch { /* 폴더 없음 → 원고 0편 */ }
  const out = [];
  for (const f of files) {
    try {
      const c = JSON.parse(readFileSync(new URL(f, DIR), 'utf8').replace(/^\uFEFF/, ''));
      const bad = checkColumn(c, f.slice(0, -5));
      if (c.publish !== true || !isDate(c.reviewed_on) || !isDate(c.approved_on)) bad.push('공개 승인 전');
      if (bad.length) console.log(` 칼럼 ${f}: ${preview ? '미리보기로만 표시' : '공개하지 않음'} — ${bad.join(', ')}`);
      if (!bad.length || (preview && !bad.some(b => !/공개 승인 전|확인 필요/.test(b)))) out.push(c);
    } catch (e) { console.error(` 칼럼 ${f}: 읽지 못해 공개하지 않음 — ${e.message}`); }   // 한 편이 잘못돼도 서버는 뜬다
  }
  return out.sort((a, b) => b.date.localeCompare(a.date) || b.logNo.localeCompare(a.logNo));
}

/* ---------- 화면 틀: 첫 화면 파일에서 같은 부분을 가져온다 ---------- */
const shell = readFileSync(INDEX_FILE, 'utf8').replace(/\r\n/g, '\n');
const between = (a, b, from = 0) => {
  const i = shell.indexOf(a, from), j = i < 0 ? -1 : shell.indexOf(b, i);
  if (j < 0) { console.error(` ⚠️ 첫 화면 파일에서 “${a}” 구간을 찾지 못해 /column 화면에서 그 부분이 빠집니다.`); return ''; }
  return shell.slice(i, j + b.length);
};
const abs = (h) => h.replace(/href="#(?!top" class="back")/g, 'href="/#');   // 다른 주소에서 쓰므로 첫 화면 메뉴 주소로
const part = (name) => abs(between(`<!--[${name}]`, `<!--[/${name}]-->`)).replace(/<!--[\s\S]*?-->/g, '').trim();
const menuOn = (h) => h.replaceAll('<a href="/column">이슈·칼럼</a>', '<a href="/column" class="on">이슈·칼럼</a>');
const P = {
  css: between('<style>', '</style>').replace(/<\/?style>/g, ''),
  fonts: between('<link rel="preconnect"', '<style>').replace('<style>', ''),
  head: menuOn(part('공용 머리')), foot: part('공용 꼬리'),
  shorts: part('공용 쇼츠'), shortsJs: part('공용 쇼츠코드'), menuJs: part('공용 메뉴코드'),
};
const ver = (s) => createHash('sha1').update(s).digest('hex').slice(0, 10);
const CSS_VER = ver(P.css);
const JS_VER = ver(readFileSync(new URL('./public/column.js', import.meta.url)));   // 정적 파일은 Cloudflare 가 4시간 보관하므로, 내용이 바뀌면 주소도 바뀌게 한다

function page({ site, title, desc, path, type = 'website', extraHead = '', body, scripts = '', noindex }) {
  const url = path ? site + path : '';
  return `<!DOCTYPE html>
<html lang="ko">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(title)} | 공인노무사 김경동</title>
${desc ? `<meta name="description" content="${esc(desc)}">\n` : ''}${noindex ? '<meta name="robots" content="noindex">\n' : ''}${url ? `<link rel="canonical" href="${esc(url)}">
<meta property="og:type" content="${type}">
<meta property="og:site_name" content="${SITE_NAME}">
<meta property="og:title" content="${esc(title)}">
<meta property="og:description" content="${esc(desc)}">
<meta property="og:url" content="${esc(url)}">
<meta property="og:image" content="${site}/img/og-card-kkd.png">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta name="twitter:card" content="summary_large_image">
` : ''}<link rel="icon" type="image/png" sizes="32x32" href="/img/favicon-cpla-32.png"><link rel="icon" type="image/png" sizes="180x180" href="/img/favicon-cpla-180.png">
${P.fonts}<link rel="stylesheet" href="/column.css?v=${CSS_VER}">
<noscript><style>.bl-card[hidden]{display:flex}</style></noscript>
${extraHead}</head>
<body>
${P.head}
<main>
${body}
</main>
${P.foot}
<script src="/column.js?v=${JS_VER}"></script>
${scripts}${P.menuJs}
</body>
</html>
`;
}

const crumbLd = (site, last) => ({
  '@type': 'BreadcrumbList',
  itemListElement: [{ name: '홈', item: `${site}/` }, { name: '이슈·칼럼', item: `${site}/column` }, ...(last ? [last] : [])]
    .map((x, i) => ({ '@type': 'ListItem', position: i + 1, ...x })),
});

/* ---------- 카드와 글 머리 ---------- */
const TAG = '<span class="kc-tag">핵심 문답</span>';
const noOf = (p) => (p.link.match(/\/(\d+)$/) || [])[1] || '';
const img = (src, alt, lazy = true) => /^https:\/\//.test(src || '') ? `<img alt="${esc(alt)}"${lazy ? ' loading="lazy" decoding="async"' : ''} referrerpolicy="no-referrer" src="${esc(src)}">` : '';
// 카드 그림과 같은 그림의 큰 판 (public/column.js bigThumb 와 같은 규칙. 없으면 그 스크립트가 카드 그림으로 되돌린다)
const bigThumb = (u) => String(u || '').replace(/^https:\/\/blogthumb\.pstatic\.net\/(.+\?type=)w3$/, 'https://mblogthumb-phinf.pstatic.net/$1w800');
const cardHref = (p, has) => has.has(noOf(p)) ? `href="/column/${noOf(p)}"` : `href="/#blog/${noOf(p)}"`;   // 요약이 없는 글은 홈페이지 안 전문 화면

const listCard = (p, has, hidden) => {
  const pic = img(p.thumb, p.title);
  return `<a class="bl-card" data-no="${noOf(p)}" ${cardHref(p, has)}${hidden ? ' hidden' : ''}><span class="bl-th${pic ? '' : ' noimg'}">${pic}</span><span class="bl-body"><span class="bl-tt">${esc(p.title)}</span><span class="bl-dt">${esc(dot(p.date))}${has.has(noOf(p)) ? TAG : ''}</span></span></a>`;
};
/* 첫 화면 띠: index.html 의 card(p) 와 같은 모양. 화면 스크립트가 같은 카드로 다시 그린다 */
const heroCard = (p, has) => {
  const pic = img(p.thumb, p.title);
  return `<a class="hv-card" ${cardHref(p, has)}><span class="vthumb${pic ? '' : ' noimg'}" style="display:block">${pic}</span><span class="vmeta" style="display:block"><span class="t">${esc(p.title)}</span><span class="d">${esc(dot(p.date))}${has.has(noOf(p)) ? TAG : ''}</span></span></a>`;
};

function articlePage(c, { site, items, others, has, noindex }) {
  const path = `/column/${c.logNo}`, url = site + path;
  const thumbOf = (o) => (items.find(p => noOf(p) === o.logNo) || {}).thumb || '';
  const pic = img(bigThumb(thumbOf(c)), c.title, false);
  // 화면에 실제로 보이는 내용만 담는다
  const ld = {
    '@context': 'https://schema.org',
    '@graph': [
      {
        '@type': 'Article', '@id': `${url}#article`, mainEntityOfPage: url, headline: c.title, articleSection: c.category, inLanguage: 'ko',
        datePublished: `${c.published}T00:00:00+09:00`, dateModified: `${c.updated}T00:00:00+09:00`,
        author: { '@type': 'Person', name: '김경동', jobTitle: '공인노무사', url: `${site}/`, worksFor: { '@id': `${site}/#office` } },
        publisher: { '@id': `${site}/#office` },
      },
      {
        '@type': 'LocalBusiness', '@id': `${site}/#office`, name: SITE_NAME, url: `${site}/`, telephone: '+82-2-6952-9297',
        address: { '@type': 'PostalAddress', postalCode: '06158', addressRegion: '서울시', addressLocality: '강남구', streetAddress: '테헤란로 441, 송암빌딩 5층', addressCountry: 'KR' },
      },
      crumbLd(site, { name: c.title, item: url }),
    ],
  };
  // 머리(그림·제목·날짜)와 끝(예약·목록으로)은 index.html 의 글 전문 화면(openPost·footHtml)과 같은 모양
  const body = `<section class="block" id="blogPost"><div class="wrap"><article class="bp-wrap kc">
<a class="bp-back" href="/column" data-bp-back>← 목록으로</a>
<span class="bp-hero bl-th${pic ? '' : ' noimg'}">${pic}</span>
<div class="bp-head"><div class="bp-cat">ISSUE &amp; COLUMN</div>
<h1>${esc(c.title)}</h1>
<div class="bp-meta"><time datetime="${c.date}">${dot(c.date)}</time> · 김경동 공인노무사 · ${esc(c.category)}</div></div>
<div class="kc-sum"><h2>요약</h2>
${c.summary.split(/\n+/).filter(s => s.trim()).map(s => `<p>${esc(s.trim())}</p>`).join('\n')}
</div>
<h2>핵심 문답</h2>
${c.qa.map(x => `<div class="kc-qa"><h3>${esc(x.q)}</h3><p>${esc(x.a)}</p></div>`).join('\n')}
<div class="kc-more" hidden><button type="button" class="btn btn-ghost" id="kcMore" data-no="${c.logNo}" aria-controls="kcFull" aria-expanded="false">전문 이어 읽기</button>
<p class="kc-msg" id="kcMsg" role="status"></p>
<div class="bp-body" id="kcFull" hidden></div></div>
<h2>근거</h2>
<ul class="kc-basis">
${c.basis.map(b => `<li>${esc(b)}</li>`).join('\n')}
</ul>
<p class="kc-dates">법령 확인 <time datetime="${c.law_checked_on}">${dot(c.law_checked_on)}</time> · 요약 게시 <time datetime="${c.published}">${dot(c.published)}</time>${c.updated !== c.published ? ` · 수정 <time datetime="${c.updated}">${dot(c.updated)}</time>` : ''}</p>
<div class="kc-who"><b>김경동 공인노무사</b><br>${SITE_NAME}</div>
<p class="bp-note">${esc(DISCLAIMER)}</p>
<div class="bp-foot"><p>비슷한 일로 고민 중이시면 상담을 예약하세요.</p><div class="bp-acts"><a class="btn btn-primary" href="${NAVER_BOOK}" target="_blank" rel="noopener">네이버 예약</a><a class="btn btn-ghost" href="tel:0269529297">전화 예약 02-6952-9297</a><a class="btn btn-ghost" href="/#consult">AI 음성 상담 시작 <span class="ar">→</span></a></div></div>
<div class="bp-end"><a class="bp-back" href="/column" data-bp-back style="margin:0">← 목록으로</a></div>
${others.length ? `<h2>다른 칼럼</h2>\n<div class="bl-grid">${others.map(o => listCard({ title: o.title, date: o.date, link: o.source_url, thumb: thumbOf(o) }, has)).join('')}</div>` : ''}
</article></div></section>`;
  return page({ site, title: c.title, desc: c.description, path, type: 'article', extraHead: jsonLd(ld) + '\n', body, noindex });
}

function listPage(items, { site, has, noindex }) {
  const desc = '김경동 공인노무사가 쓴 노동 이슈 해설과 실무 칼럼 목록입니다. 해고, 임금, 근로시간 등 노동 문제를 다룹니다.';
  const body = `<section class="block view-on" id="blog"><div class="wrap">
<div class="sec-head"><span class="eyebrow center-eyebrow center">ISSUE &amp; COLUMN</span>
<h1>인사노무 이슈와 칼럼</h1>
<p>김경동 공인노무사가 쓴 노동 이슈 해설과 실무 칼럼입니다.</p></div>
${items.length ? `<div class="bl-grid" id="blogGrid">
${items.map((p, i) => listCard(p, has, i >= PAGE)).join('\n')}
</div>
<div class="bl-more"><button type="button" class="btn btn-ghost bl-loadmore" id="blogMore" hidden>더 보기 <span class="n"></span></button></div>`
    : '<div class="bp-fail"><p>지금은 목록을 불러오지 못했습니다.<br>몇 분 뒤에 다시 시도하시거나 전화로 문의해 주세요.</p><div class="bp-acts"><a class="btn btn-primary" href="/column">다시 시도</a><a class="btn btn-ghost" href="tel:0269529297">전화 02-6952-9297</a></div></div>'}
</div></section>
${P.shorts}`;
  return page({ site, title: '인사노무 이슈와 칼럼', desc, path: '/column', extraHead: jsonLd({ '@context': 'https://schema.org', ...crumbLd(site) }) + '\n', body, scripts: P.shortsJs + '\n', noindex });
}

/* getBlogItems(): 블로그 목록 [{title, link, date, thumb}] — 갖고 있는 목록을 바로 주고, 없으면 잠깐 기다린다 */
export function mountColumns(app, { site, getBlogItems }) {
  const preview = process.env.COLUMN_PREVIEW === '1';
  const columns = loadColumns(preview);
  const byNo = new Map(columns.map(c => [c.logNo, c]));
  for (const s of [HERO_SLOT, NOS_SLOT]) if (!shell.includes(s)) console.error(` ⚠️ 첫 화면 파일에 자리 ${s} 가 없습니다.`);
  // 글번호는 loadColumns 가 숫자만 통과시킨다
  const home = columns.length ? shell.replace(NOS_SLOT, () => `<script>window.__columns=${JSON.stringify([...byNo.keys()])}</script>`) : shell;
  console.log(` 칼럼 고유 주소: ${columns.length}편${preview ? ' (미리보기)' : ''}`);

  // 목록 = 블로그 목록 + 목록에 아직 없는 칼럼(블로그 목록을 못 받은 때)
  const allItems = async () => {
    const items = await getBlogItems(), nos = new Set(items.map(noOf));
    const extra = columns.filter(c => !nos.has(c.logNo)).map(c => ({ title: c.title, date: c.date, link: c.source_url, thumb: '' }));
    return extra.length ? [...items, ...extra].sort((a, b) => (b.date || '').localeCompare(a.date || '')) : items;
  };
  const html = (res, body, status = 200) => {
    if (preview || status === 404) res.set('X-Robots-Tag', 'noindex');
    res.status(status).set('Cache-Control', status === 200 ? 'public, max-age=0' : 'no-store').type('html').send(body);
  };

  app.get(['/', '/index.html'], async (req, res) => {
    const cards = (await getBlogItems()).slice(0, HERO_COUNT).map(p => heroCard(p, byNo)).join('');
    html(res, cards ? home.replace(HERO_SLOT, () => `>${cards}</div>`) : home);
  });

  app.get('/column.css', (req, res) => {   // 첫 화면 <style> 과 같은 내용. 내용이 바뀌면 ?v= 가 바뀐다
    res.set('Cache-Control', req.query.v === CSS_VER ? 'public, max-age=31536000, immutable' : 'public, max-age=0').type('css').send(P.css);
  });

  app.get('/column', async (req, res) => html(res, listPage(await allItems(), { site, has: byNo, noindex: preview })));

  app.get('/column/:no', async (req, res) => {
    const c = byNo.get(req.params.no);
    if (c) return html(res, articlePage(c, { site, items: await getBlogItems(), others: columns.filter(o => o !== c).slice(0, 2), has: byNo, noindex: preview }));
    html(res, page({ site, title: '찾을 수 없는 글', noindex: true, body: '<section class="block"><div class="wrap"><div class="bp-fail"><h1>찾을 수 없는 글입니다.</h1><p>주소가 바뀌었거나 아직 준비되지 않은 글입니다.</p><a class="btn btn-ghost" href="/column">← 목록으로</a></div></div></section>' }), 404);
  });

  app.get('/sitemap.xml', async (req, res) => {
    const newest = (await getBlogItems())[0]?.date || '';
    const top = newest > HOME_EDITED ? newest : HOME_EDITED;   // 첫 화면과 목록은 새 글이 올라오면 바뀐 것
    const urls = [[`${site}/`, top], [`${site}/column`, [top, ...columns.map(c => c.updated)].sort().at(-1)]];
    for (const c of columns) urls.push([`${site}/column/${c.logNo}`, c.updated]);
    res.type('application/xml; charset=utf-8').set('Cache-Control', 'public, max-age=3600');
    res.send(`<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
${urls.map(([u, d]) => `  <url><loc>${esc(u)}</loc><lastmod>${d}</lastmod></url>`).join('\n')}
</urlset>
`);
  });
}
