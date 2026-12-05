const toggle=document.querySelector('#nav-toggle'), sidebar=document.querySelector('#chapters');
function menu(open){document.body.classList.toggle('nav-open',open);toggle.setAttribute('aria-expanded',String(open));}
toggle.onclick=()=>menu(toggle.getAttribute('aria-expanded')!=='true');
document.addEventListener('keydown',e=>{if(e.key==='Escape'&&document.body.classList.contains('nav-open')){menu(false);toggle.focus()}});
document.addEventListener('click',e=>{if(!sidebar.contains(e.target)&&!toggle.contains(e.target)) menu(false)});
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
    ['Start here', ['', 'installation', 'quickstart']],
    ['Providers', ['providers']],
    ['Integrations', ['ssh-agent', 'totp', 'fido2-passkeys', 'pam', 'portal']],
    ['Reference', ['cli', 'configuration', 'reference/generated']],
    ['Development', ['developers/wasm-provider-guide', 'developers/packagers']],
    ['Help', ['troubleshooting', 'faq']]
  ];
  const parents = new Map([
    ['commands','cli'], ['config','configuration'], ['protocol','developers/wasm-provider-guide'],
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
