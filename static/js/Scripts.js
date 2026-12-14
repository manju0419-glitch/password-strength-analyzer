console.log("SecureCheck JavaScript loaded!");
const passwordInput = document.getElementById("password");
const analyzeBtn = document.getElementById("analyzeBtn");
const generateBtn = document.getElementById("generateBtn");
const toggleBtn = document.getElementById("togglePassword");

const results = document.getElementById("results");
const errorBox = document.getElementById("error");

toggleBtn.addEventListener("click", () => {
    const hidden = passwordInput.type === "password";
    passwordInput.type = hidden ? "text" : "password";
    toggleBtn.textContent = hidden ? "HIDE" : "SHOW";
});

function resetResults() {
    results.classList.add("hidden");
    errorBox.textContent = "";
    document.getElementById("strengthBar").style.width = "0%";
    document.getElementById("rating").textContent = "Not analyzed";
}

passwordInput.addEventListener("input", resetResults);

analyzeBtn.addEventListener("click", analyzePassword);

passwordInput.addEventListener("keydown", event => {
    if (event.key === "Enter") analyzePassword();
});

async function analyzePassword() {
    const password = passwordInput.value;

    if (!password) {
        errorBox.textContent = "Please enter a password.";
        return;
    }

    analyzeBtn.disabled = true;
    analyzeBtn.textContent = "Analyzing...";
    errorBox.textContent = "";

    try {
        const response = await fetch("/analyze", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({ password })
        });

        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.error || "Analysis failed.");
        }

        displayResults(data);

    } catch (error) {
        errorBox.textContent = error.message;
    } finally {
        analyzeBtn.disabled = false;
        analyzeBtn.textContent = "Analyze Password →";
    }
}

function displayResults(data) {
    results.classList.remove("hidden");

    const score = data.score ?? 0;
    const rating = data.rating ?? "Unknown";

    document.getElementById("score").textContent = score + "/100";
    document.getElementById("rating").textContent = rating;

    document.getElementById("entropy").textContent =
        data.entropy_bits ?? data.entropy ?? "--";

    document.getElementById("crackTime").textContent =
        data.crack_time ?? data.estimated_crack_time ?? "--";

    const bar = document.getElementById("strengthBar");
    bar.style.width = Math.max(0, Math.min(100, score)) + "%";

    const issues = data.issues || [];
    const suggestions = data.suggestions || [];

    fillList("issues", issues);
    fillList("suggestions", suggestions);
}

function fillList(id, items) {
    const list = document.getElementById(id);
    list.replaceChildren();

    if (!items.length) {
        const li = document.createElement("li");
        li.textContent = "None detected.";
        list.appendChild(li);
        return;
    }

    items.forEach(item => {
        const li = document.createElement("li");
        li.textContent = item;
        list.appendChild(li);
    });
}

generateBtn.addEventListener("click", async () => {
    errorBox.textContent = "";

    try {
        const response = await fetch("/generate?length=16");

        if (!response.ok) throw new Error("Generation failed.");

        const data = await response.json();

        passwordInput.value = data.password;
        passwordInput.type = "text";
        toggleBtn.textContent = "HIDE";

        await analyzePassword();

    } catch (error) {
        errorBox.textContent = error.message;
    }
});