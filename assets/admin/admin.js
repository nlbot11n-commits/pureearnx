(function(){
"use strict";

const $ = id => document.getElementById(id);

async function api(path, options={}){
  const opts = {...options, credentials:"include"};
  opts.headers = {"Content-Type":"application/json", ...(options.headers||{})};
  const response = await fetch(path, opts);
  let data = {};
  try { data = await response.json(); } catch {}
  if(response.status === 401){
    location.href="/admin.html";
    throw new Error("Admin authentication required.");
  }
  return {response,data};
}

async function checkAdmin(){
  try{
    const {response,data}=await api("/api/admin/me");
    if(!response.ok || !data.success){
      location.href="/admin.html";
      return false;
    }
    $("adminIdentity").textContent="Admin: "+data.admin.username;
    return true;
  }catch{
    return false;
  }
}

async function loadUsers(){
  const body=$("usersTableBody");
  const msg=$("usersMessage");
  body.innerHTML="<tr><td colspan='6'>Loading users...</td></tr>";
  msg.textContent="";
  try{
    const q=encodeURIComponent($("userSearch").value.trim());
    const status=encodeURIComponent($("userStatus").value);
    const {data}=await api("/api/admin/users?search="+q+"&status="+status+"&limit=100");
    if(!data.success) throw new Error(data.error||"Could not load users.");
    const users=data.users||[];
    $("statUsers").textContent=String(data.total ?? users.length);
    $("statActive").textContent=String(data.active_count ?? users.filter(u=>u.status==="active").length);
    if(!users.length){
      body.innerHTML="<tr><td colspan='6'>No users found.</td></tr>";
      return;
    }
    body.innerHTML=users.map(u=>{
      const vip=u.vip_plan_name ? escapeHtml(u.vip_plan_name) : "No active VIP";
      const joined=u.created_at ? escapeHtml(formatDate(u.created_at)) : "—";
      return `<tr>
        <td><div class="user-main">${escapeHtml(u.mobile||u.id||"—")}</div><div class="user-sub">${escapeHtml(u.id||"")}</div></td>
        <td><span class="status ${escapeHtml(u.status||"")}">${escapeHtml(u.status||"—")}</span></td>
        <td><strong>৳${money(u.balance)}</strong><div class="user-sub">Earned: ৳${money(u.total_earned)}<br>Withdrawn: ৳${money(u.total_withdrawn)}</div></td>
        <td>${vip}<div class="user-sub">${u.vip_expires_at?escapeHtml(formatDate(u.vip_expires_at)):""}</div></td>
        <td>${escapeHtml(u.referral_id||"—")}<div class="user-sub">Referred by: ${escapeHtml(u.referred_by||"—")}</div></td>
        <td>${joined}</td>
      </tr>`;
    }).join("");
  }catch(e){
    body.innerHTML="<tr><td colspan='6'>Could not load users.</td></tr>";
    msg.textContent=e.message;
  }
}

async function loadSubmissionCount(){
  try{
    const {data}=await api("/api/admin/task-submissions?status=pending");
    const list=data.submissions||[];
    $("statPending").textContent=String(list.length);
  }catch{}
}

async function loadSubmissions(){
  const box=$("submissionsList");
  const msg=$("submissionsMessage");
  box.innerHTML="Loading...";
  msg.textContent="";
  try{
    const {data}=await api("/api/admin/task-submissions?status=pending");
    const list=data.submissions||[];
    $("statPending").textContent=String(list.length);
    if(!list.length){box.innerHTML="<div class='notice'>No pending task proofs.</div>";return;}
    box.innerHTML="";
    list.forEach(item=>{
      const card=document.createElement("div");
      card.className="submission-card";
      card.innerHTML=`<strong>${escapeHtml(item.task_title||"Task")}</strong>
        <div class="user-sub">User: ${escapeHtml(item.user_mobile||item.user_id||"—")} · Reward: ৳${money(item.reward)}</div>
        <div class="proof"></div>
        <textarea class="review-note" placeholder="Optional admin note / rejection reason"></textarea>
        <div class="review-actions">
          <button class="approve">Approve</button>
          <button class="reject">Reject</button>
        </div>`;
      card.querySelector(".proof").textContent=item.proof||"(No proof)";
      const note=card.querySelector(".review-note");
      card.querySelector(".approve").onclick=()=>reviewSubmission(item.id,"approve",note.value);
      card.querySelector(".reject").onclick=()=>reviewSubmission(item.id,"reject",note.value);
      box.appendChild(card);
    });
  }catch(e){
    box.innerHTML="";
    msg.textContent=e.message;
  }
}

async function reviewSubmission(id,action,note){
  if(!confirm(action==="approve"?"Approve this submission and credit the reward?":"Reject this submission?")) return;
  try{
    const {data}=await api("/api/admin/task-submissions/"+encodeURIComponent(id)+"/"+action,{
      method:"POST",body:JSON.stringify({note})
    });
    if(!data.success) throw new Error(data.error||"Action failed.");
    await loadSubmissions();
    await loadUsers();
  }catch(e){alert(e.message);}
}

async function logout(){
  try{await fetch("/api/admin/logout",{method:"POST",credentials:"include"});}catch{}
  location.href="/admin.html";
}

function money(v){return Number(v||0).toFixed(2)}
function formatDate(v){const d=new Date(v);return Number.isNaN(d.getTime())?String(v):d.toLocaleString()}
function escapeHtml(v){return String(v??"").replaceAll("&","&amp;").replaceAll("<","&lt;").replaceAll(">","&gt;").replaceAll('"',"&quot;").replaceAll("'","&#039;")}

function showSection(name){
  document.querySelectorAll(".panel-section").forEach(x=>x.classList.add("hidden"));
  const target=$("section-"+name);
  if(target) target.classList.remove("hidden");
  document.querySelectorAll(".nav-item").forEach(b=>b.classList.toggle("active",b.dataset.section===name));
  if(name==="users") loadUsers();
  if(name==="submissions") loadSubmissions();
}

document.addEventListener("DOMContentLoaded",async()=>{
  if($("adminLoginForm")){
    $("adminLoginForm").addEventListener("submit",async e=>{
      e.preventDefault();
      $("loginMessage").textContent="Signing in...";
      try{
        const {response,data}=await api("/api/admin/login",{
          method:"POST",
          body:JSON.stringify({username:$("username").value.trim(),password:$("password").value})
        });
        if(!response.ok||!data.success) throw new Error(data.error||"Login failed.");
        location.href="/admin-dashboard.html";
      }catch(e){$("loginMessage").textContent=e.message;}
    });
    return;
  }

  if(!$("adminIdentity")) return;
  if(!await checkAdmin()) return;
  $("logoutBtn").onclick=logout;
  $("refreshUsersBtn").onclick=loadUsers;
  $("searchUsersBtn").onclick=loadUsers;
  $("refreshSubmissionsBtn").onclick=loadSubmissions;
  $("userSearch").addEventListener("keydown",e=>{if(e.key==="Enter")loadUsers()});
  document.querySelectorAll(".nav-item").forEach(btn=>{
    btn.addEventListener("click",()=>{
      if(btn.classList.contains("disabled-nav")) return;
      showSection(btn.dataset.section);
    });
  });
  await loadUsers();
  await loadSubmissionCount();
});
})(); 
