/* [칼럼 주소 2026-12-24] 이슈·칼럼 공용 화면 스크립트 — /column 목록, 칼럼 화면(/column/글번호), 첫 화면 파일의 글 전문 화면이 같이 쓴다
   · 목록: 16개씩 더 보기, 돌아왔을 때 보던 위치 · 칼럼: “전문 이어 읽기” · 공통: “← 목록으로”, 그림 대신 보기, 전문 HTML 한 번 더 거르기 */
(function(){
  const store = {   // 저장이 막힌 브라우저에서도 화면은 그대로 동작
    get(k){ try { return sessionStorage.getItem(k); } catch (e) { return null; } },
    set(k, v){ try { sessionStorage.setItem(k, v); } catch (e) {} },
    del(k){ try { sessionStorage.removeItem(k); } catch (e) {} },
  };
  const isPlain = (e) => e.button === 0 && !e.metaKey && !e.ctrlKey && !e.shiftKey && !e.altKey;

  /* ---- 그림: 카드 그림(blogthumb …type=w3, 550폭)과 같은 그림의 큰 판(w800). 큰 판이 없으면 카드 그림 → 정사각 → COLUMN 글자 */
  const bigThumb = (u) => /^https:\/\//.test(u || '') ? u.replace(/^https:\/\/blogthumb\.pstatic\.net\/(.+\?type=)w3$/, 'https://mblogthumb-phinf.pstatic.net/$1w800') : '';
  function nextImg(img){
    const s = img.src;
    if (/mblogthumb-phinf\.pstatic\.net\/.+\?type=w800$/.test(s)) img.src = s.replace('mblogthumb-phinf', 'blogthumb').replace(/w800$/, 'w3');
    else if (/[?&]type=w3$/.test(s)) img.src = s.replace(/w3$/, 's3');
    else { const box = img.parentElement; img.remove(); box.classList.add('noimg'); }
  }
  document.addEventListener('error', (e) => { if (e.target.tagName === 'IMG' && e.target.parentElement && e.target.parentElement.matches('.bl-th')) nextImg(e.target); }, true);
  document.querySelectorAll('.bl-th img').forEach(i => { if (i.complete && !i.naturalWidth && i.currentSrc) nextImg(i); });   // 이 코드보다 먼저 실패한 그림

  /* ---- 전문: 서버가 정리한 HTML이지만, 한 번 더 허용하지 않은 태그·이벤트 속성·자바스크립트 주소를 지움. 위에 이미 보인 카드 그림은 본문에서 뺌 */
  const ALLOW = /^(P|BR|STRONG|EM|U|S|A|H3|HR|UL|OL|LI|BLOCKQUOTE|DIV|TABLE|TBODY|TR|TH|TD|FIGURE|IMG|B|SPAN)$/;
  const imgKey = (u) => { try { return new URL(u).pathname; } catch (e) { return ''; } };
  function clean(root, thumb){
    root.querySelectorAll('*').forEach(n => {
      if (!ALLOW.test(n.tagName)) { n.remove(); return; }
      [...n.attributes].forEach(at => { if (/^on/i.test(at.name) || /^\s*javascript:/i.test(at.value) || at.name === 'style') n.removeAttribute(at.name); });
      if (n.tagName === 'IMG') { if (!/^https:\/\/[a-z0-9.-]+\.pstatic\.net\//i.test(n.getAttribute('src') || '')) n.remove(); else n.setAttribute('referrerpolicy', 'no-referrer'); }
      if (n.tagName === 'A') { n.target = '_blank'; n.rel = 'noopener nofollow'; }
    });
    const key = imgKey(thumb);
    const same = key && [...root.querySelectorAll('img')].find(i => imgKey(i.src) === key);
    if (same) (same.closest('figure') || same).remove();
  }
  window.kimPost = { bigThumb, clean };

  /* ---- 목록 ↔ 글: 목록 카드에서 들어온 글의 “← 목록으로”는 브라우저 뒤로 가기와 같게(기록이 쌓이지 않게), 아니면 /column 으로 */
  document.addEventListener('click', (e) => {
    const a = e.target.closest && e.target.closest('a');
    if (!a || !isPlain(e)) return;
    if (a.matches('#blogGrid a')) store.set('kimOpen', a.href);
    else if (a.matches('[data-bp-back]')) {
      if (history.state && history.state.fromList) { e.preventDefault(); history.back(); }
      else store.set('kimBack', '1');
    }
  });
  if (store.get('kimOpen') === location.href) history.replaceState({ fromList: true }, '');
  store.del('kimOpen');

  /* ---- 목록 화면: 카드는 서버가 모두 보내고 17번째부터 숨겨 둔다 */
  const grid = document.getElementById('blogGrid'), more = document.getElementById('blogMore');
  if (grid) {
    const PAGE = 16, cards = [...grid.children];
    cards.forEach(a => { if (/^https:/.test(a.getAttribute('href')) && a.dataset.no) { a.href = '/#blog/' + a.dataset.no; a.removeAttribute('target'); a.removeAttribute('rel'); } });   // 요약이 없는 글: 홈페이지 안 전문 화면
    let shown = 0;
    const show = (n) => {
      shown = Math.min(cards.length, Math.max(PAGE, n));
      cards.forEach((a, i) => { a.hidden = i >= shown; });
      more.hidden = shown >= cards.length;
      more.querySelector('.n').textContent = `(${shown} / ${cards.length})`;
    };
    more.addEventListener('click', () => show(shown + PAGE));
    window.addEventListener('pagehide', () => store.set('kimList', JSON.stringify({ shown, y: Math.round(scrollY) })));

    // 뒤로 가기·새로고침·“← 목록으로”로 오면 보던 개수와 위치로, 메뉴로 새로 오면 맨 위
    const nav = (performance.getEntriesByType('navigation')[0] || {}).type;
    const back = store.get('kimBack') === '1' || nav === 'back_forward' || nav === 'reload';
    store.del('kimBack');
    let last = null;
    try { last = back ? JSON.parse(store.get('kimList')) : null; } catch (e) {}
    show(last && last.shown || PAGE);
    if (last && last.y > 0) {
      if ('scrollRestoration' in history) history.scrollRestoration = 'manual';
      let moved = false;
      ['wheel', 'touchstart', 'keydown', 'mousedown'].forEach(t => addEventListener(t, () => { moved = true; }, { once: true, passive: true }));
      const go = () => { if (!moved) scrollTo({ top: last.y, behavior: 'instant' }); };
      go(); addEventListener('load', go, { once: true }); setTimeout(go, 600);   // 아래 1분 노동법이 늦게 들어와도 같은 자리
    }
  }

  /* ---- 칼럼 화면: 전문 이어 읽기 (/api/blog-post) — 실패하거나 스크립트가 없으면 링크 그대로 블로그 원문 */
  const btn = document.getElementById('kcMore');
  if (btn) {
    const box = document.getElementById('kcFull'), msg = document.getElementById('kcMsg'), no = btn.dataset.no;
    const label = (open) => { btn.textContent = open ? '전문 접기' : '전문 이어 읽기'; btn.setAttribute('aria-expanded', String(open)); };
    btn.removeAttribute('target');
    label(false);
    let busy = false, failed = false;
    btn.addEventListener('click', (e) => {
      if (failed || !isPlain(e)) return;   // 실패 뒤에는 보통 링크(블로그 원문)
      e.preventDefault();
      if (busy) return;
      if (box.firstChild) { box.hidden = !box.hidden; label(!box.hidden); return; }
      busy = true; msg.textContent = '전문을 불러오는 중입니다…';
      fetch('/api/blog-post/' + no, { cache: 'no-store' })
        .then(r => r.ok ? r.json() : Promise.reject(new Error(r.status)))
        .then(j => {
          if (!j.html) throw new Error('빈 글');
          box.innerHTML = j.html; clean(box, j.thumb);
          const note = document.querySelector('.kc .bp-note');   // 면책 문구는 아래에 이미 있으므로 전문 안의 같은 문장은 뺌
          box.querySelectorAll('p').forEach(p => { if (note && p.textContent.trim() === note.textContent.trim()) p.remove(); });
          box.hidden = false; msg.textContent = ''; label(true);
        })
        .catch(() => { failed = true; btn.target = '_blank'; btn.textContent = '블로그에서 전문 보기'; btn.removeAttribute('aria-expanded'); msg.textContent = '지금은 홈페이지에서 전문을 불러오지 못했습니다. 네이버 블로그에서 바로 보실 수 있습니다.'; })
        .finally(() => { busy = false; });
    });
  }

  /* ---- 아래 바로가기 “맨 위로”: 첫 화면 파일에는 라우터가 따로 있으므로 /column 쪽에서만 */
  if (/^\/column/.test(location.pathname)) document.querySelectorAll('.quicknav a.back').forEach(a => a.addEventListener('click', (e) => { e.preventDefault(); scrollTo({ top: 0, behavior: 'smooth' }); }));
})();
