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
