(function(){
"use strict";

/* =========================================================
   BASIC HELPERS
========================================================= */

const $ = id => document.getElementById(id);

async function api(path, options = {}) {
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

  try {
    data = await response.json();
  } catch {}

  if (response.status === 401) {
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

async function checkAdmin() {
  try {
    const { response, data } =
      await api("/api/admin/me");

    if (!response.ok || !data.success) {
      location.href = "/admin.html";
      return false;
    }

    if ($("adminIdentity")) {
      $("adminIdentity").textContent =
        "Admin: " + (data.admin?.username || "Admin");
    }

    return true;

  } catch {
    return false;
  }
}


/* =========================================================
   USERS
========================================================= */

async function loadUsers() {

  const body = $("usersTableBody");
  const msg = $("usersMessage");

  if (!body) return;

  body.innerHTML =
    "<tr><td colspan='6'>Loading users...</td></tr>";

  if (msg) {
    msg.textContent = "";
  }

  try {

    const q =
      encodeURIComponent(
        ($("userSearch")?.value || "").trim()
      );

    const status =
      encodeURIComponent(
        $("userStatus")?.value || "all"
      );

    const { data } =
      await api(
        "/api/admin/users?search=" +
        q +
        "&status=" +
        status +
        "&limit=100"
      );

    if (!data.success) {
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

    if ($("statUsers")) {
      $("statUsers").textContent =
        String(total);
    }

    if ($("statActive")) {
      $("statActive").textContent =
        String(activeCount);
    }

    if (!users.length) {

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
              formatDate(u.created_at)
            )
          : "—";


      return `
        <tr>

          <td>
            <div class="user-main">
              ${escapeHtml(
                u.mobile || u.id || "—"
              )}
            </div>

            <div class="user-sub">
              ${escapeHtml(u.id || "")}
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


  } catch (e) {

    body.innerHTML =
      "<tr><td colspan='6'>Could not load users.</td></tr>";

    if (msg) {
      msg.textContent =
        e.message;
    }
  }
}


/* =========================================================
   TASK SUBMISSION COUNT
========================================================= */

async function loadSubmissionCount() {

  try {

    const { data } =
      await api(
        "/api/admin/task-submissions?status=pending"
      );

    const list =
      data.submissions || [];

    if ($("statPending")) {
      $("statPending").textContent =
        String(list.length);
    }

  } catch {}
}


/* =========================================================
   TASK SUBMISSIONS
========================================================= */

async function loadSubmissions() {

  const box =
    $("submissionsList");

  const msg =
    $("submissionsMessage");

  if (!box) return;

  box.innerHTML =
    "Loading...";

  if (msg) {
    msg.textContent = "";
  }

  try {

    const { data } =
      await api(
        "/api/admin/task-submissions?status=pending"
      );

    const list =
      data.submissions || [];

    if ($("statPending")) {
      $("statPending").textContent =
        String(list.length);
    }


    if (!list.length) {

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
            item.task_title || "Task"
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


  } catch (e) {

    box.innerHTML = "";

    if (msg) {
      msg.textContent =
        e.message;
    }
  }
}


/* =========================================================
   REVIEW SUBMISSION
========================================================= */

async function reviewSubmission(
  id,
  action,
  note
) {

  const question =
    action === "approve"
      ? "Approve this submission and credit the reward?"
      : "Reject this submission?";


  if (!confirm(question)) {
    return;
  }


  try {

    const { data } =
      await api(
        "/api/admin/task-submissions/" +
        encodeURIComponent(id) +
        "/" +
        action,
        {
          method: "POST",

          body: JSON.stringify({
            note: note || ""
          })
        }
      );


    if (!data.success) {
      throw new Error(
        data.error ||
        "Action failed."
      );
    }


    await loadSubmissions();
    await loadUsers();

  } catch (e) {

    alert(e.message);
  }
}


/* =========================================================
   TASK MANAGEMENT
========================================================= */

let adminTasks = [];


/* =========================================================
   LOAD TASKS
========================================================= */

async function loadTasks() {

  const body =
    $("tasksTableBody");

  const message =
    $("tasksMessage");

  if (!body) return;


  body.innerHTML = `
    <tr>
      <td colspan="8">
        Loading tasks...
      </td>
    </tr>
  `;


  if (message) {
    message.textContent = "";
  }


  try {

    const { response, data } =
      await api(
        "/api/admin/tasks"
      );


    if (!response.ok ||
        !data.success) {

      throw new Error(
        data.error ||
        "Could not load tasks."
      );
    }


    adminTasks =
      data.tasks || [];


    if (!adminTasks.length) {

      body.innerHTML = `
        <tr>
          <td colspan="8">
            No tasks found.
          </td>
        </tr>
      `;

      return;
    }


    body.innerHTML =
      adminTasks.map(
        renderTaskRow
      ).join("");


  } catch (e) {

    body.innerHTML = `
      <tr>
        <td colspan="8">
          Could not load tasks.
        </td>
      </tr>
    `;

    if (message) {
      message.textContent =
        e.message;
    }
  }
}


/* =========================================================
   TASK ROW
========================================================= */

function renderTaskRow(task) {

  const active =
    Number(task.active) === 1;


  const proof =
    Number(task.proof_required) === 1
      ? "Required"
      : "Not required";


  const start =
    task.start_at
      ? formatDate(task.start_at)
      : "Any time";


  const end =
    task.end_at
      ? formatDate(task.end_at)
      : "No end";


  const statusClass =
    active
      ? "task-active"
      : "task-inactive";


  const statusText =
    active
      ? "Active"
      : "Disabled";


  return `
    <tr>

      <td class="task-title-cell">

        <div class="task-title-main">
          ${escapeHtml(
            task.title || "Untitled Task"
          )}
        </div>

        <div class="task-title-sub">
          ${escapeHtml(
            task.description || ""
          )}
        </div>

        <div class="task-id">
          ID:
          ${escapeHtml(
            task.id || ""
          )}
        </div>

      </td>


      <td>
        ${escapeHtml(
          task.task_type || "other"
        )}
      </td>


      <td>
        <strong>
          ৳${money(task.reward)}
        </strong>
      </td>


      <td>
        ${Number(
          task.daily_limit || 0
        )}
      </td>


      <td>
        ${proof}
      </td>


      <td>
        <span class="${statusClass}">
          ${statusText}
        </span>
      </td>


      <td>

        <div>
          ${escapeHtml(
            start
          )}
        </div>

        <div class="task-title-sub">
          ${escapeHtml(
            end
          )}
        </div>

      </td>


      <td>

        <div class="task-actions">

          <button
            class="task-small-btn task-edit-btn"
            data-task-action="edit"
            data-task-id="${escapeHtml(
              task.id
            )}">
            Edit
          </button>

          <button
            class="task-small-btn task-toggle-btn"
            data-task-action="toggle"
            data-task-id="${escapeHtml(
              task.id
            )}">
            ${active ? "Disable" : "Enable"}
          </button>

        </div>

      </td>

    </tr>
  `;
}


/* =========================================================
   OPEN NEW TASK FORM
========================================================= */

function openNewTaskForm() {

  const editor =
    $("taskEditor");

  if (!editor) return;


  $("taskEditorTitle").textContent =
    "Add New Task";


  $("taskId").value = "";

  $("taskTitle").value = "";

  $("taskDescription").value = "";

  $("taskType").value =
    "visit";

  $("taskTargetUrl").value =
    "";

  $("taskReward").value =
    "5";

  $("taskDailyLimit").value =
    "1";

  $("taskStartAt").value =
    "";

  $("taskEndAt").value =
    "";

  $("taskProofRequired").checked =
    true;

  $("taskActive").checked =
    true;


  editor.classList.remove(
    "hidden"
  );


  editor.scrollIntoView({
    behavior: "smooth",
    block: "start"
  });
}


/* =========================================================
   EDIT TASK
========================================================= */

function editTask(id) {

  const task =
    adminTasks.find(
      item =>
        String(item.id) ===
        String(id)
    );


  if (!task) {

    alert(
      "Task could not be found."
    );

    return;
  }


  const editor =
    $("taskEditor");

  if (!editor) return;


  $("taskEditorTitle").textContent =
    "Edit Task";


  $("taskId").value =
    task.id || "";


  $("taskTitle").value =
    task.title || "";


  $("taskDescription").value =
    task.description || "";


  $("taskType").value =
    task.task_type || "other";


  /*
   * If an old task has a custom
   * task_type not present in the
   * select list, temporarily add it.
   */
  const typeSelect =
    $("taskType");

  const typeValue =
    task.task_type || "other";


  const exists =
    Array.from(
      typeSelect.options
    ).some(
      option =>
        option.value ===
        typeValue
    );


  if (!exists) {

    const option =
      document.createElement(
        "option"
      );

    option.value =
      typeValue;

    option.textContent =
      typeValue;

    typeSelect.appendChild(
      option
    );

  }


  typeSelect.value =
    typeValue;


  $("taskTargetUrl").value =
    task.target_url || "";


  $("taskReward").value =
    Number(task.reward || 0);


  $("taskDailyLimit").value =
    Number(
      task.daily_limit || 0
    );


  $("taskStartAt").value =
    toDateTimeLocal(
      task.start_at
    );


  $("taskEndAt").value =
    toDateTimeLocal(
      task.end_at
    );


  $("taskProofRequired").checked =
    Number(
      task.proof_required
    ) === 1;


  $("taskActive").checked =
    Number(
      task.active
    ) === 1;


  editor.classList.remove(
    "hidden"
  );


  editor.scrollIntoView({
    behavior: "smooth",
    block: "start"
  });
}


/* =========================================================
   CLOSE TASK FORM
========================================================= */

function closeTaskForm() {

  const editor =
    $("taskEditor");

  if (editor) {
    editor.classList.add(
      "hidden"
    );
  }
}


/* =========================================================
   SAVE TASK
========================================================= */

async function saveTask(event) {

  event.preventDefault();


  const saveButton =
    $("saveTaskBtn");

  const message =
    $("tasksMessage");


  const id =
    $("taskId").value.trim();


  const title =
    $("taskTitle").value.trim();


  const description =
    $("taskDescription").value.trim();


  const taskType =
    $("taskType").value.trim();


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
    $("taskProofRequired").checked
      ? 1
      : 0;


  const active =
    $("taskActive").checked
      ? 1
      : 0;


  const startAt =
    fromDateTimeLocal(
      $("taskStartAt").value
    );


  const endAt =
    fromDateTimeLocal(
      $("taskEndAt").value
    );


  if (!title) {

    alert(
      "Task title is required."
    );

    return;
  }


  if (!Number.isFinite(reward) ||
      reward < 0) {

    alert(
      "Reward must be 0 or greater."
    );

    return;
  }


  if (!Number.isInteger(
        dailyLimit
      ) ||
      dailyLimit < 0) {

    alert(
      "Daily limit must be a whole number of 0 or greater."
    );

    return;
  }


  if (startAt &&
      endAt) {

    const start =
      new Date(startAt);

    const end =
      new Date(endAt);


    if (
      !Number.isNaN(start.getTime()) &&
      !Number.isNaN(end.getTime()) &&
      end <= start
    ) {

      alert(
        "End time must be later than start time."
      );

      return;
    }
  }


  const payload = {

    title,

    description,

    task_type:
      taskType || "other",

    target_url:
      targetUrl,

    reward,

    daily_limit:
      dailyLimit,

    proof_required:
      proofRequired,

    active,

    start_at:
      startAt,

    end_at:
      endAt
  };


  try {

    saveButton.disabled =
      true;

    saveButton.textContent =
      "Saving...";


    const method =
      id
        ? "PUT"
        : "POST";


    const path =
      id
        ? "/api/admin/tasks/" +
          encodeURIComponent(id)
        : "/api/admin/tasks";


    const {
      response,
      data
    } =
      await api(
        path,
        {
          method,
          body:
            JSON.stringify(
              payload
            )
        }
      );


    if (!response.ok ||
        !data.success) {

      throw new Error(
        data.error ||
        "Could not save task."
      );
    }


    if (message) {

      message.textContent =
        id
          ? "Task updated successfully."
          : "Task created successfully.";
    }


    closeTaskForm();

    await loadTasks();


  } catch (e) {

    if (message) {
      message.textContent =
        e.message;
    }

    alert(e.message);


  } finally {

    saveButton.disabled =
      false;

    saveButton.textContent =
      "Save Task";
  }
}


/* =========================================================
   TOGGLE TASK
========================================================= */

async function toggleTask(id) {

  const task =
    adminTasks.find(
      item =>
        String(item.id) ===
        String(id)
    );


  if (!task) {

    alert(
      "Task could not be found."
    );

    return;
  }


  const currentlyActive =
    Number(task.active) === 1;


  const newStatus =
    currentlyActive
      ? 0
      : 1;


  const question =
    currentlyActive
      ? "Disable this task?\n\nExisting submission history will remain safe."
      : "Enable this task?";


  if (!confirm(question)) {
    return;
  }


  try {

    const {
      response,
      data
    } =
      await api(
        "/api/admin/tasks/" +
        encodeURIComponent(
          id
        ),
        {
          method: "PUT",

          body:
            JSON.stringify({
              title:
                task.title || "",

              description:
                task.description || "",

              task_type:
                task.task_type || "other",

              target_url:
                task.target_url || "",

              reward:
                Number(
                  task.reward || 0
                ),

              daily_limit:
                Number(
                  task.daily_limit || 0
                ),

              proof_required:
                Number(
                  task.proof_required || 0
                ),

              active:
                newStatus,

              start_at:
                task.start_at || null,

              end_at:
                task.end_at || null
            })
        }
      );


    if (!response.ok ||
        !data.success) {

      throw new Error(
        data.error ||
        "Could not change task status."
      );
    }


    await loadTasks();


  } catch (e) {

    alert(e.message);
  }
}


/* =========================================================
   TASK BUTTON EVENTS
========================================================= */

function handleTaskTableClick(event) {

  const button =
    event.target.closest(
      "[data-task-action]"
    );


  if (!button) {
    return;
  }


  const action =
    button.dataset.taskAction;


  const id =
    button.dataset.taskId;


  if (!id) {
    return;
  }


  if (action === "edit") {
    editTask(id);
  }


  if (action === "toggle") {
    toggleTask(id);
  }
}


/* =========================================================
   LOGOUT
========================================================= */

async function logout() {

  try {

    await fetch(
      "/api/admin/logout",
      {
        method: "POST",
        credentials: "include"
      }
    );

  } catch {}


  location.href =
    "/admin.html";
}


/* =========================================================
   FORMATTERS
========================================================= */

function money(value) {

  const number =
    Number(value || 0);

  return number.toFixed(2);
}


function formatDate(value) {

  const date =
    new Date(value);

  if (
    Number.isNaN(
      date.getTime()
    )
  ) {

    return String(value);
  }


  return date.toLocaleString();
}


/*
 * Convert database datetime into
 * datetime-local input format.
 */
function toDateTimeLocal(value) {

  if (!value) {
    return "";
  }


  const date =
    new Date(value);


  if (
    Number.isNaN(
      date.getTime()
    )
  ) {

    return String(value)
      .replace(" ", "T")
      .slice(0,16);
  }


  const year =
    date.getFullYear();


  const month =
    String(
      date.getMonth() + 1
    ).padStart(2, "0");


  const day =
    String(
      date.getDate()
    ).padStart(2, "0");


  const hours =
    String(
      date.getHours()
    ).padStart(2, "0");


  const minutes =
    String(
      date.getMinutes()
    ).padStart(2, "0");


  return (
    year +
    "-" +
    month +
    "-" +
    day +
    "T" +
    hours +
    ":" +
    minutes
  );
}


/*
 * Convert datetime-local value
 * into a Worker/D1 friendly UTC
 * ISO string.
 */
function fromDateTimeLocal(value) {

  if (!value) {
    return null;
  }


  const date =
    new Date(value);


  if (
    Number.isNaN(
      date.getTime()
    )
  ) {

    return null;
  }


  return date.toISOString();
}


/* =========================================================
   HTML ESCAPE
========================================================= */

function escapeHtml(value) {

  return String(
    value ?? ""
  )
  .replaceAll(
    "&",
    "&amp;"
  )
  .replaceAll(
    "<",
    "&lt;"
  )
  .replaceAll(
    ">",
    "&gt;"
  )
  .replaceAll(
    '"',
    "&quot;"
  )
  .replaceAll(
    "'",
    "&#039;"
  );
}


/* =========================================================
   SECTION NAVIGATION
========================================================= */

function showSection(name) {

  document
    .querySelectorAll(
      ".panel-section"
    )
    .forEach(
      section =>
        section.classList.add(
          "hidden"
        )
    );


  const target =
    $("section-" + name);


  if (target) {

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


  if (name === "users") {
    loadUsers();
  }


  if (name === "submissions") {
    loadSubmissions();
  }


  if (name === "tasks") {
    loadTasks();
  }
}


/* =========================================================
   LOGIN PAGE
========================================================= */

function setupLoginPage() {

  const form =
    $("adminLoginForm");


  if (!form) {
    return false;
  }


  form.addEventListener(
    "submit",
    async event => {

      event.preventDefault();


      const message =
        $("loginMessage");


      if (message) {
        message.textContent =
          "Signing in...";
      }


      try {

        const {
          response,
          data
        } =
          await api(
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


        if (
          !response.ok ||
          !data.success
        ) {

          throw new Error(
            data.error ||
            "Login failed."
          );
        }


        location.href =
          "/admin-dashboard.html";


      } catch (e) {

        if (message) {
          message.textContent =
            e.message;
        }
      }

    }
  );


  return true;
}


/* =========================================================
   DASHBOARD INIT
========================================================= */

document.addEventListener(
  "DOMContentLoaded",
  async () => {

    /*
     * If this is the login page,
     * stop here.
     */
    if (
      setupLoginPage()
    ) {
      return;
    }


    /*
     * If this is not the
     * dashboard page, stop.
     */
    if (!$("adminIdentity")) {
      return;
    }


    /*
     * Verify admin session.
     */
    if (
      !await checkAdmin()
    ) {
      return;
    }


    /* -----------------------------
       LOGOUT
    ------------------------------ */

    if ($("logoutBtn")) {

      $("logoutBtn")
        .onclick =
          logout;
    }


    /* -----------------------------
       USERS
    ------------------------------ */

    if ($("refreshUsersBtn")) {

      $("refreshUsersBtn")
        .onclick =
          loadUsers;
    }


    if ($("searchUsersBtn")) {

      $("searchUsersBtn")
        .onclick =
          loadUsers;
    }


    if ($("userSearch")) {

      $("userSearch")
        .addEventListener(
          "keydown",
          event => {

            if (
              event.key ===
              "Enter"
            ) {

              loadUsers();
            }

          }
        );
    }


    /* -----------------------------
       SUBMISSIONS
    ------------------------------ */

    if ($("refreshSubmissionsBtn")) {

      $("refreshSubmissionsBtn")
        .onclick =
          loadSubmissions;
    }


    /* -----------------------------
       TASKS
    ------------------------------ */

    if ($("addTaskBtn")) {

      $("addTaskBtn")
        .onclick =
          openNewTaskForm;
    }


    if ($("refreshTasksBtn")) {

      $("refreshTasksBtn")
        .onclick =
          loadTasks;
    }


    if ($("cancelTaskBtn")) {

      $("cancelTaskBtn")
        .onclick =
          closeTaskForm;
    }


    if ($("taskForm")) {

      $("taskForm")
        .addEventListener(
          "submit",
          saveTask
        );
    }


    if ($("tasksTableBody")) {

      $("tasksTableBody")
        .addEventListener(
          "click",
          handleTaskTableClick
        );
    }


    /* -----------------------------
       NAVIGATION
    ------------------------------ */

    document
      .querySelectorAll(
        ".nav-item"
      )
      .forEach(button => {

        button.addEventListener(
          "click",
          () => {

            if (
              button.classList.contains(
                "disabled-nav"
              )
            ) {
              return;
            }


            showSection(
              button.dataset.section
            );

          }
        );

      });


    /* -----------------------------
       INITIAL DATA
    ------------------------------ */

    await loadUsers();

    await loadSubmissionCount();

  }
);

})();
