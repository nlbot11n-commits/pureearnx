(function(){
"use strict";

const $ = id => document.getElementById(id);

/* =========================================================
API HELPER
========================================================= */

async function api(path, options = {}){

const opts = {
...options,
credentials: "include"
};

opts.headers = {
"Content-Type": "application/json",
...(options.headers || {})
};

const response = await fetch(path, opts);

let data = {};

try{
data = await response.json();
}catch{}

if(response.status === 401){

location.href = "/admin.html";

throw new Error("Admin authentication required.");

}

return {
response,
data
};
}

/* =========================================================
ADMIN SESSION
========================================================= */

async function checkAdmin(){

try{

const {
  response,
  data
} = await api("/api/admin/me");

if(!response.ok || !data.success){

  location.href = "/admin.html";

  return false;
}

if($("adminIdentity")){

  $("adminIdentity").textContent =
    "Admin: " + data.admin.username;
}

return true;

}catch{

return false;

}
}

/* =========================================================
USERS
========================================================= */

async function loadUsers(){

const body = $("usersTableBody");
const msg = $("usersMessage");

if(!body) return;

body.innerHTML =
"<tr><td colspan='6'>Loading users...</td></tr>";

if(msg){
msg.textContent = "";
}

try{

const q =
  encodeURIComponent(
    $("userSearch")?.value.trim() || ""
  );

const status =
  encodeURIComponent(
    $("userStatus")?.value || "all"
  );

const {
  data
} = await api(
  "/api/admin/users?search=" +
  q +
  "&status=" +
  status +
  "&limit=100"
);

if(!data.success){

  throw new Error(
    data.error || "Could not load users."
  );
}

const users = data.users || [];

const total =
  data.pagination?.total ??
  users.length;

const activeCount =
  users.filter(
    u => u.status === "active"
  ).length;

if($("statUsers")){
  $("statUsers").textContent =
    String(total);
}

if($("statActive")){
  $("statActive").textContent =
    String(activeCount);
}

if(!users.length){

  body.innerHTML =
    "<tr><td colspan='6'>No users found.</td></tr>";

  return;
}

body.innerHTML = users.map(u => {

  const vip =
    u.active_vip?.plan_name
      ? escapeHtml(
          u.active_vip.plan_name
        )
      : "No active VIP";

  const vipExpiry =
    u.active_vip?.expires_at
      ? escapeHtml(
          formatDate(
            u.active_vip.expires_at
          )
        )
      : "";

  const joined =
    u.created_at
      ? escapeHtml(
          formatDate(
            u.created_at
          )
        )
      : "—";

  return `
    <tr>

      <td>
        <div class="user-main">
          ${escapeHtml(
            u.mobile ||
            u.id ||
            "—"
          )}
        </div>

        <div class="user-sub">
          ${escapeHtml(
            u.id || ""
          )}
        </div>
      </td>

      <td>
        <span class="status ${escapeHtml(
          u.status || ""
        )}">
          ${escapeHtml(
            u.status || "—"
          )}
        </span>
      </td>

      <td>
        <strong>
          ৳${money(u.balance)}
        </strong>

        <div class="user-sub">
          Earned:
          ৳${money(u.total_earned)}
          <br>
          Withdrawn:
          ৳${money(u.total_withdrawn)}
        </div>
      </td>

      <td>
        ${vip}

        <div class="user-sub">
          ${vipExpiry}
        </div>
      </td>

      <td>
        ${escapeHtml(
          u.referral_id || "—"
        )}

        <div class="user-sub">
          Referred by:
          ${escapeHtml(
            u.referred_by || "—"
          )}
        </div>
      </td>

      <td>
        ${joined}
      </td>

    </tr>
  `;

}).join("");

}catch(e){

body.innerHTML =
  "<tr><td colspan='6'>Could not load users.</td></tr>";

if(msg){
  msg.textContent =
    e.message;
}

}
}

/* =========================================================
PENDING SUBMISSION COUNT
========================================================= */

async function loadSubmissionCount(){

try{

const {
  data
} = await api(
  "/api/admin/task-submissions?status=pending"
);

const list =
  data.submissions || [];

if($("statPending")){

  $("statPending").textContent =
    String(list.length);
}

}catch{

if($("statPending")){
  $("statPending").textContent = "—";
}

}
}

/* =========================================================
TASK SUBMISSIONS
========================================================= */

async function loadSubmissions(){

const box =
$("submissionsList");

const msg =
$("submissionsMessage");

if(!box) return;

box.innerHTML =
"Loading...";

if(msg){
msg.textContent = "";
}

try{

const {
  data
} = await api(
  "/api/admin/task-submissions?status=pending"
);

const list =
  data.submissions || [];

if($("statPending")){

  $("statPending").textContent =
    String(list.length);
}

if(!list.length){

  box.innerHTML =
    "<div class='notice'>No pending task proofs.</div>";

  return;
}

box.innerHTML = "";

list.forEach(item => {

  const card =
    document.createElement("div");

  card.className =
    "submission-card";

  card.innerHTML = `

    <strong>
      ${escapeHtml(
        item.task_title ||
        "Task"
      )}
    </strong>

    <div class="user-sub">
      User:
      ${escapeHtml(
        item.user_mobile ||
        item.user_id ||
        "—"
      )}

      · Reward:
      ৳${money(item.reward)}
    </div>

    <div class="proof"></div>

    <textarea
      class="review-note"
      placeholder="Optional admin note / rejection reason"
    ></textarea>

    <div class="review-actions">

      <button class="approve">
        Approve
      </button>

      <button class="reject">
        Reject
      </button>

    </div>
  `;

  card.querySelector(".proof")
    .textContent =
      item.proof ||
      "(No proof)";

  const note =
    card.querySelector(
      ".review-note"
    );

  card.querySelector(".approve")
    .onclick = () =>
      reviewSubmission(
        item.id,
        "approve",
        note.value
      );

  card.querySelector(".reject")
    .onclick = () =>
      reviewSubmission(
        item.id,
        "reject",
        note.value
      );

  box.appendChild(card);

});

}catch(e){

box.innerHTML = "";

if(msg){
  msg.textContent =
    e.message;
}

}
}

async function reviewSubmission(
id,
action,
note
){

if(
!confirm(
action === "approve"
? "Approve this submission and credit the reward?"
: "Reject this submission?"
)
){

return;

}

try{

const {
  data
} = await api(
  "/api/admin/task-submissions/" +
  encodeURIComponent(id) +
  "/" +
  action,
  {
    method: "POST",
    body: JSON.stringify({
      note
    })
  }
);

if(!data.success){

  throw new Error(
    data.error ||
    "Action failed."
  );
}

await loadSubmissions();

await loadUsers();

}catch(e){

alert(e.message);

}
}

/* =========================================================
TASK MANAGEMENT
========================================================= */

async function loadTasks(){

const body =
$("tasksTableBody");

const msg =
$("tasksMessage");

if(!body) return;

body.innerHTML =
"<tr><td colspan='7'>Loading tasks...</td></tr>";

if(msg){
msg.textContent = "";
}

try{

const {
  data
} = await api(
  "/api/admin/tasks"
);

if(!data.success){

  throw new Error(
    data.error ||
    "Could not load tasks."
  );
}

const tasks =
  data.tasks || [];

if(!tasks.length){

  body.innerHTML = `
    <tr>
      <td colspan="7">
        No tasks created yet.
      </td>
    </tr>
  `;

  return;
}

body.innerHTML =
  tasks.map(task => {

    const active =
      Number(task.active) === 1;

    const proof =
      Number(task.proof_required) === 1
        ? "Required"
        : "No";

    return `

      <tr>

        <td>

          <div class="user-main">
            ${escapeHtml(
              task.title ||
              "Untitled Task"
            )}
          </div>

          <div class="user-sub">
            ${escapeHtml(
              task.id || ""
            )}
          </div>

        </td>

        <td>
          ${escapeHtml(
            task.task_type ||
            "—"
          )}
        </td>

        <td>
          <strong>
            ৳${money(task.reward)}
          </strong>
        </td>

        <td>
          ${escapeHtml(
            task.daily_limit ??
            "—"
          )}
        </td>

        <td>
          ${proof}
        </td>

        <td>

          <span class="status ${
            active
              ? "active"
              : "inactive"
          }">

            ${
              active
                ? "Active"
                : "Disabled"
            }

          </span>

        </td>

        <td>

          <div class="review-actions">

            <button
              class="secondary-btn"
              data-edit-task="${escapeHtml(
                task.id
              )}"
            >
              Edit
            </button>

            <button
              class="${
                active
                  ? "reject"
                  : "approve"
              }"
              data-toggle-task="${escapeHtml(
                task.id
              )}"
              data-active="${
                active ? "1" : "0"
              }"
            >

              ${
                active
                  ? "Disable"
                  : "Enable"
              }

            </button>

          </div>

        </td>

      </tr>

    `;

  }).join("");


body
  .querySelectorAll(
    "[data-edit-task]"
  )
  .forEach(button => {

    button.onclick = () => {

      const id =
        button.dataset.editTask;

      const task =
        tasks.find(
          item =>
            String(item.id) ===
            String(id)
        );

      if(task){

        openTaskForm(task);
      }

    };

  });


body
  .querySelectorAll(
    "[data-toggle-task]"
  )
  .forEach(button => {

    button.onclick = async () => {

      const id =
        button.dataset.toggleTask;

      const currentlyActive =
        button.dataset.active === "1";

      await toggleTask(
        id,
        currentlyActive
      );

    };

  });

}catch(e){

body.innerHTML =
  "<tr><td colspan='7'>Could not load tasks.</td></tr>";

if(msg){
  msg.textContent =
    e.message;
}

}
}

/* =========================================================
TASK FORM
========================================================= */

function openTaskForm(task = null){

const editor =
$("taskEditor");

if(!editor) return;

editor.classList.remove("hidden");

if(task){

$("taskEditorTitle").textContent =
  "Edit Task";

$("taskId").value =
  task.id || "";

$("taskTitle").value =
  task.title || "";

$("taskType").value =
  task.task_type || "website";

$("taskTargetUrl").value =
  task.target_url || "";

$("taskReward").value =
  task.reward ?? "";

$("taskDailyLimit").value =
  task.daily_limit ?? 1;

$("taskProofRequired").value =
  Number(task.proof_required) === 1
    ? "1"
    : "0";

$("taskDescription").value =
  task.description || "";

$("taskActive").value =
  Number(task.active) === 1
    ? "1"
    : "0";

$("taskStartAt").value =
  toDateTimeLocal(
    task.start_at
  );

$("taskEndAt").value =
  toDateTimeLocal(
    task.end_at
  );

}else{

$("taskEditorTitle").textContent =
  "Add New Task";

$("taskId").value = "";

$("taskTitle").value = "";

$("taskType").value =
  "website";

$("taskTargetUrl").value = "";

$("taskReward").value = "";

$("taskDailyLimit").value =
  "1";

$("taskProofRequired").value =
  "1";

$("taskDescription").value = "";

$("taskActive").value =
  "1";

$("taskStartAt").value = "";

$("taskEndAt").value = "";

}

editor.scrollIntoView({
behavior: "smooth",
block: "start"
});
}

function closeTaskForm(){

const editor =
$("taskEditor");

if(!editor) return;

editor.classList.add("hidden");

if($("taskForm")){
$("taskForm").reset();
}

if($("taskId")){
$("taskId").value = "";
}

if($("taskDailyLimit")){
$("taskDailyLimit").value =
"1";
}

if($("taskProofRequired")){
$("taskProofRequired").value =
"1";
}

if($("taskActive")){
$("taskActive").value =
"1";
}

if($("taskFormMessage")){
$("taskFormMessage").textContent =
"";
}
}

/* =========================================================
SAVE TASK
========================================================= */

async function saveTask(event){

event.preventDefault();

const message =
$("taskFormMessage");

const saveButton =
$("saveTaskBtn");

if(message){
message.textContent =
"Saving task...";
}

if(saveButton){
saveButton.disabled = true;
}

try{

const id =
  $("taskId").value.trim();

const title =
  $("taskTitle").value.trim();

const taskType =
  $("taskType").value;

const targetUrl =
  $("taskTargetUrl").value.trim();

const reward =
  Number(
    $("taskReward").value
  );

const dailyLimit =
  Number(
    $("taskDailyLimit").value
  );

const proofRequired =
  Number(
    $("taskProofRequired").value
  );

const description =
  $("taskDescription").value.trim();

const active =
  Number(
    $("taskActive").value
  );

const startAt =
  $("taskStartAt").value ||
  null;

const endAt =
  $("taskEndAt").value ||
  null;


if(!title){

  throw new Error(
    "Task title is required."
  );
}

if(
  !Number.isFinite(reward) ||
  reward < 0
){

  throw new Error(
    "Enter a valid reward."
  );
}

if(
  !Number.isInteger(dailyLimit) ||
  dailyLimit < 0
){

  throw new Error(
    "Daily limit must be a whole number."
  );
}

if(
  proofRequired !== 0 &&
  proofRequired !== 1
){

  throw new Error(
    "Invalid proof setting."
  );
}


const payload = {

  title,

  description,

  task_type:
    taskType || "website",

  target_url:
    targetUrl,

  reward,

  daily_limit:
    dailyLimit,

  proof_required:
    proofRequired,

  active:

    active === 1
      ? 1
      : 0,

  start_at:
    startAt,

  end_at:
    endAt
};


let result;

if(id){

  result =
    await api(
      "/api/admin/tasks/" +
      encodeURIComponent(id),
      {
        method: "PUT",
        body:
          JSON.stringify(
            payload
          )
      }
    );

}else{

  result =
    await api(
      "/api/admin/tasks",
      {
        method: "POST",
        body:
          JSON.stringify(
            payload
          )
      }
    );
}


if(
  !result.data.success
){

  throw new Error(
    result.data.error ||
    "Could not save task."
  );
}


if(message){

  message.textContent =
    id
      ? "Task updated successfully."
      : "Task created successfully.";
}


await loadTasks();

setTimeout(
  closeTaskForm,
  500
);

}catch(e){

if(message){
  message.textContent =
    e.message;
}

}finally{

if(saveButton){
  saveButton.disabled = false;
}

}
}

/* =========================================================
ENABLE / DISABLE TASK
========================================================= */

async function toggleTask(
id,
currentlyActive
){

const action =
currentlyActive
? "disable"
: "enable";

const question =
currentlyActive
? "Disable this task? Existing submission history will be kept."
: "Enable this task?";

if(!confirm(question)){
return;
}

try{

const {
  data
} = await api(
  "/api/admin/tasks/" +
  encodeURIComponent(id),
  {
    method: "PUT",
    body: JSON.stringify({
      active:
        currentlyActive
          ? 0
          : 1
    })
  }
);

if(!data.success){

  throw new Error(
    data.error ||
    "Could not " +
    action +
    " task."
  );
}

await loadTasks();

}catch(e){

alert(e.message);

}
}

/* =========================================================
LOGOUT
========================================================= */

async function logout(){

try{

await fetch(
  "/api/admin/logout",
  {
    method: "POST",
    credentials: "include"
  }
);

}catch{}

location.href =
"/admin.html";
}

/* =========================================================
HELPERS
========================================================= */

function money(value){

return Number(
value || 0
).toFixed(2);
}

function formatDate(value){

const d =
new Date(value);

return Number.isNaN(
d.getTime()
)
? String(value)
: d.toLocaleString();
}

function toDateTimeLocal(value){

if(!value){
return "";
}

const d =
new Date(value);

if(
Number.isNaN(
d.getTime()
)
){

return String(value)
  .replace(" ", "T")
  .slice(0,16);

}

const pad =
n =>
String(n)
.padStart(2,"0");

return (
d.getFullYear() +
"-" +
pad(d.getMonth()+1) +
"-" +
pad(d.getDate()) +
"T" +
pad(d.getHours()) +
":" +
pad(d.getMinutes())
);
}

function escapeHtml(value){

return String(
value ?? ""
)
.replaceAll(
"&",
"&"
)
.replaceAll(
"<",
"<"
)
.replaceAll(
">",
">"
)
.replaceAll(
'"',
"""
)
.replaceAll(
"'",
"'"
);
}

/* =========================================================
SECTION NAVIGATION
========================================================= */

function showSection(name){

document
.querySelectorAll(
".panel-section"
)
.forEach(section => {

  section.classList.add(
    "hidden"
  );

});

const target =
$("section-" + name);

if(target){

target.classList.remove(
  "hidden"
);

}

document
.querySelectorAll(
".nav-item"
)
.forEach(button => {

  button.classList.toggle(
    "active",
    button.dataset.section ===
    name
  );

});

if(name === "users"){
loadUsers();
}

if(name === "submissions"){
loadSubmissions();
}

if(name === "tasks"){
loadTasks();
}
}

/* =========================================================
STARTUP
========================================================= */

document.addEventListener(
"DOMContentLoaded",
async () => {

/*
 * Admin login page
 */

if($("adminLoginForm")){

  $("adminLoginForm")
    .addEventListener(
      "submit",
      async event => {

        event.preventDefault();

        $("loginMessage").textContent =
          "Signing in...";

        try{

          const {
            response,
            data
          } = await api(
            "/api/admin/login",
            {
              method: "POST",
              body:
                JSON.stringify({
                  username:
                    $("username")
                      .value
                      .trim(),

                  password:
                    $("password")
                      .value
                })
            }
          );


          if(
            !response.ok ||
            !data.success
          ){

            throw new Error(
              data.error ||
              "Login failed."
            );
          }


          location.href =
            "/admin-dashboard.html";

        }catch(e){

          $("loginMessage")
            .textContent =
              e.message;
        }

      }
    );

  return;
}


/*
 * Dashboard
 */

if(!$("adminIdentity")){
  return;
}


if(!await checkAdmin()){
  return;
}


/* Logout */

if($("logoutBtn")){

  $("logoutBtn")
    .onclick =
      logout;
}


/* Users */

if($("refreshUsersBtn")){

  $("refreshUsersBtn")
    .onclick =
      loadUsers;
}

if($("searchUsersBtn")){

  $("searchUsersBtn")
    .onclick =
      loadUsers;
}

if($("userSearch")){

  $("userSearch")
    .addEventListener(
      "keydown",
      event => {

        if(
          event.key === "Enter"
        ){

          loadUsers();
        }

      }
    );
}


/* Submissions */

if($("refreshSubmissionsBtn")){

  $("refreshSubmissionsBtn")
    .onclick =
      loadSubmissions;
}


/* Tasks */

if($("refreshTasksBtn")){

  $("refreshTasksBtn")
    .onclick =
      loadTasks;
}


if($("addTaskBtn")){

  $("addTaskBtn")
    .onclick =
      () =>
        openTaskForm();
}


if($("cancelTaskBtn")){

  $("cancelTaskBtn")
    .onclick =
      closeTaskForm;
}


if($("taskForm")){

  $("taskForm")
    .addEventListener(
      "submit",
      saveTask
    );
}


/* Navigation */

document
  .querySelectorAll(
    ".nav-item"
  )
  .forEach(button => {

    button.addEventListener(
      "click",
      () => {

        if(
          button.classList.contains(
            "disabled-nav"
          )
        ){

          return;
        }

        showSection(
          button.dataset.section
        );

      }
    );

  });


/* Initial data */

await loadUsers();

await loadSubmissionCount();

}
);

})();
