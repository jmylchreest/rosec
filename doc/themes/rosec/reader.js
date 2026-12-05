const toggle = document.querySelector('#nav-toggle');
const sidebar = document.querySelector('#chapters');
const mobile = matchMedia('(max-width: 780px)');
const searchPanel = document.querySelector('#searchpanel');
const page = document.documentElement;
const main = document.querySelector('main');

function menu(open, restoreFocus = false) {
  page.classList.toggle('nav-open', open);
  toggle.setAttribute('aria-expanded', String(open));
  main.inert = open;
  if (open) {
    const active = sidebar.querySelector('[aria-current=page]') || sidebar.querySelector("a");
    active?.focus({ preventScroll: true });
    active?.scrollIntoView({ block: 'nearest' });
  } else if (restoreFocus) {
    toggle.focus();
  }
}

toggle.addEventListener('click', () => menu(!page.classList.contains('nav-open')));
document.querySelector('.nav-backdrop').addEventListener('click', () => menu(false, true));
document.addEventListener('keydown', (event) => {
  if (event.key === 'Escape' && page.classList.contains('nav-open')) menu(false, true);
});
document.addEventListener('click', (event) => {
  if (page.classList.contains('nav-open') && !sidebar.contains(event.target) && !toggle.contains(event.target)) {
    menu(false);
  }
});
searchPanel.addEventListener('focusin', () => menu(false));
mobile.addEventListener('change', () => menu(false));
window.addEventListener('pagehide', () => menu(false));

if (window.visualViewport) {
  const updateSearchHeight = () => {
    searchPanel.style.setProperty('--reader-visible-height', window.visualViewport.height + 'px');
  };
  window.visualViewport.addEventListener('resize', updateSearchHeight);
  updateSearchHeight();
}

document.querySelector('#edition').onchange=e=>location.assign(e.target.value);
for(const heading of document.querySelectorAll('article :is(h2,h3,h4)[id]')){
 const a=document.createElement('a');a.className='anchor';a.href='#'+heading.id;a.setAttribute('aria-label','Permalink to '+heading.textContent);a.textContent='#';heading.append(a);
}
const toc=new Map([...document.querySelectorAll('.outline a')].map(a=>[a.hash.slice(1),a]));
function mark(){
 let active;
 for(const id of toc.keys()){if(document.getElementById(id)?.getBoundingClientRect().top<=124)active=id;}
 for(const [id,a] of toc){if(id===active)a.setAttribute('aria-current','location');else a.removeAttribute('aria-current')}
}
window.addEventListener('scroll',mark,{passive:true});mark();

document.addEventListener('DOMContentLoaded',()=>window.hljs?.highlightAll());

// Start with the server-rendered edition tree so new pages and no-JS navigation
// both work. Group existing links by task and keep the active branch expanded.
function groupChapters() {
  const nav = sidebar.querySelector('nav');
  const home = document.querySelector('.brand').pathname;
  const links = new Map(Array.from(nav.querySelectorAll('a'), link => [
    decodeURI(link.pathname.slice(home.length)).replace(/\/$/, ''), link
  ]));
  const sections = [
    ['Start here', ['', 'installation', 'quickstart', 'configuration', 'cli']],
    ['Providers', ['providers']],
    ['Integrations', ['ssh-agent', 'totp', 'fido2-passkeys', 'pam', 'portal']],
    ['Reference', ['reference/generated']],
    ['Development', ['developers/contributing', 'developers/wasm-provider-guide', 'developers/packagers']],
    ['Help', ['troubleshooting', 'faq']]
  ];
  const parents = new Map([
    ['commands','reference/generated'], ['config','reference/generated'], ['protocol','developers/wasm-provider-guide'],
    ['developers/wasm-policy-sidecar','developers/wasm-provider-guide'],
    ['policy','developers/wasm-policy-sidecar'], ['shipped-files','developers/packagers']
  ]);
  const children = new Map();
  const roots = new Set(sections.flatMap(([, paths]) => paths));
  for (const path of links.keys()) {
    if (roots.has(path)) continue;
    let parent = parents.get(path);
    if (!parent && path.startsWith('provider-')) parent = 'providers';
    if (!parent && path.includes('/')) parent = path.slice(0, path.lastIndexOf('/'));
    if (!links.has(parent)) parent = 'reference/generated';
    if (!children.has(parent)) children.set(parent, []);
    children.get(parent).push(path);
  }
  function tree(paths) {
    const list = document.createElement('ul');
    for (const path of paths) {
      const link = links.get(path);
      if (!link) continue;
      const item = document.createElement('li');
      item.append(link);
      if (children.has(path)) {
        item.className = 'branch';
        const details = document.createElement('details');
        const summary = document.createElement('summary');
        summary.setAttribute('aria-label', 'Pages within ' + link.textContent);
        details.append(summary, tree(children.get(path)));
        details.open = item.contains(navActive) || details.contains(navActive);
        item.append(details);
      }
      list.append(item);
    }
    return list;
  }
  const navActive = nav.querySelector('[aria-current=page]');
  const fragment = document.createDocumentFragment();
  for (const [title, paths] of sections) {
    const group = document.createElement('div');
    group.className = 'nav-section';
    const label = document.createElement('h2');
    label.textContent = title;
    group.append(label, tree(paths));
    fragment.append(group);
  }
  nav.replaceChildren(fragment);
}
groupChapters();

// Colophon supplies the renderer and its theme-aware initializer.
if (document.querySelector(".prose .mermaid")) {
  const reader = document.currentScript.src;
  const renderer = document.createElement("script");
  renderer.src = new URL("vendor/mermaid/mermaid.min.js", reader);
  renderer.addEventListener("load", () => {
    const init = document.createElement("script");
    init.src = new URL("mermaid-init.js", reader);
    document.head.append(init);
  }, { once: true });
  document.head.append(renderer);
}
