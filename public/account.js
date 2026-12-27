(() => {
  const modal = document.querySelector("#loginModal");
  const openButton = document.querySelector("#loginBtn");
  const loginLabel = document.querySelector("#loginLabel");
  const form = document.querySelector("#accountForm");
  const fields = document.querySelector("#accountFields");
  const links = document.querySelector("#accountLinks");
  const back = document.querySelector("#accountBack");
  const logout = document.querySelector("#accountLogout");
  const status = document.querySelector("#accountStatus");
  const title = document.querySelector("#loginTitle");
  const description = document.querySelector("#accountDescription");
  const submit = document.querySelector("#accountSubmit");
  const username = form.elements.username;
  const password = form.elements.password;
  const email = form.elements.email;
  const emailField = document.querySelector("#registerEmailField");
  const modes = {
    login: {
      title: "Entrar na sua conta",
      description: "Acesse sua conta na Bunnini Store.",
      submit: "Entrar ♡",
    },
    register: {
      title: "Criar sua conta",
      description: "Escolha um usuário e uma senha de pelo menos 12 caracteres.",
      submit: "Registrar ♡",
    },
    recovery: {
      title: "Recuperar senha",
      description: "A recuperação por e-mail ainda está indisponível.",
    },
    signedIn: {
      title: "Minha conta",
      description: "",
    },
  };
  let mode = "login";
  let busy = false;
  let account = null;
  let csrf = "";

  function setMode(next) {
    mode = next;
    const isRegister = next === "register";
    const isAuthForm = next === "login" || isRegister;
    form.reset();
    status.textContent = "";
    fields.hidden = !isAuthForm;
    submit.hidden = !isAuthForm;
    emailField.hidden = !isRegister;
    email.disabled = !isRegister;
    username.minLength = isRegister ? 3 : 0;
    password.minLength = isRegister ? 12 : 0;
    password.autocomplete = isRegister ? "new-password" : "current-password";
    links.hidden = next !== "login";
    back.hidden = next === "login" || next === "signedIn";
    logout.hidden = next !== "signedIn";
    title.textContent = modes[next].title;
    description.textContent = account && next === "signedIn"
      ? "Conectado como " + account.username + "."
      : modes[next].description;
    if (isAuthForm) {
      submit.textContent = modes[next].submit;
      username.focus();
    } else {
      (next === "signedIn" ? logout : back).focus();
    }
  }

  function updateSession(session) {
    account = session.user;
    csrf = session.csrf;
    loginLabel.textContent = account ? "Minha conta" : "Entrar";
    const existingAdminLink = document.querySelector("#adminLink");
    if (account && account.is_admin && !existingAdminLink) {
      const adminLink = document.createElement("a");
      adminLink.id = "adminLink";
      adminLink.href = "/admin";
      adminLink.textContent = "Admin";
      adminLink.className = "login";
      openButton.parentElement.appendChild(adminLink);
    } else if ((!account || !account.is_admin) && existingAdminLink) {
      existingAdminLink.remove();
    }
  }

  async function api(path, payload) {
    const options = { credentials: "same-origin", cache: "no-store" };
    if (payload !== undefined) {
      options.method = "POST";
      options.headers = { "Content-Type": "application/json", "X-CSRF-Token": csrf };
      options.body = JSON.stringify(payload);
    }
    const response = await fetch("/api/account/" + path, options).catch(() => {
      throw new Error("Falha na conexão. Tente novamente.");
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok || typeof data.csrf !== "string") {
      if (response.status === 403) csrf = "";
      throw new Error(data.error || "Serviço de contas indisponível. Tente novamente.");
    }
    return data;
  }

  const initialSession = api("session").then((session) => {
    updateSession(session);
    if (account && !busy && modal.classList.contains("show")) setMode("signedIn");
  }).catch(() => {});

  async function perform(action, payload) {
    if (busy) return;
    busy = true;
    status.textContent = "Aguarde…";
    submit.disabled = true;
    logout.disabled = true;
    back.disabled = true;
    links.querySelectorAll("button").forEach((button) => { button.disabled = true; });
    try {
      await initialSession;
      if (!csrf) updateSession(await api("session"));
      updateSession(await api(action, payload));
      setMode(account ? "signedIn" : "login");
      status.textContent = {
        register: "Conta criada com sucesso.",
        login: "Você entrou na sua conta.",
        logout: "Você saiu da sua conta.",
      }[action];
    } catch (error) {
      status.textContent = error.message;
    } finally {
      busy = false;
      submit.disabled = false;
      logout.disabled = false;
      back.disabled = false;
      links.querySelectorAll("button").forEach((button) => { button.disabled = false; });
    }
  }

  function closeModal() {
    if (!modal.classList.contains("show")) return;
    modal.classList.remove("show");
    password.value = "";
    openButton.focus();
  }

  openButton.addEventListener("click", () => {
    modal.classList.add("show");
    if (!busy) setMode(account ? "signedIn" : "login");
  });
  modal.querySelector(".modal-close").addEventListener("click", closeModal);
  modal.addEventListener("click", (event) => {
    if (event.target === modal) closeModal();
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") closeModal();
  });
  links.querySelectorAll("[data-account-mode]").forEach((button) => {
    button.addEventListener("click", () => setMode(button.dataset.accountMode));
  });
  back.addEventListener("click", () => setMode("login"));
  logout.addEventListener("click", () => perform("logout", {}));
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    if (mode === "login" || mode === "register") {
      perform(mode, Object.fromEntries(new FormData(form)));
    }
  });
})();
