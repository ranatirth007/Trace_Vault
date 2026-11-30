/* TraceVault client-side helpers (CSP-compliant, no inline scripts). */

document.addEventListener("DOMContentLoaded", function () {
    document.querySelectorAll("form[data-confirm]").forEach(function (form) {
        form.addEventListener("submit", function (event) {
            var message = form.getAttribute("data-confirm") || "Are you sure?";
            if (!window.confirm(message)) {
                event.preventDefault();
            }
        });
    });

    document.querySelectorAll("button[data-copy]").forEach(function (btn) {
        btn.addEventListener("click", function () {
            var value = btn.getAttribute("data-copy") || "";
            if (navigator.clipboard && value) {
                navigator.clipboard.writeText(value).then(function () {
                    var original = btn.innerHTML;
                    btn.innerHTML = '<i class="bi bi-check2 me-1"></i>Copied';
                    setTimeout(function () {
                        btn.innerHTML = original;
                    }, 1500);
                });
            }
        });
    });

    document.querySelectorAll("button[data-toggle-password]").forEach(function (btn) {
        btn.addEventListener("click", function () {
            var targetId = btn.getAttribute("data-toggle-password");
            var input = document.getElementById(targetId);
            if (!input) {
                return;
            }
            var isHidden = input.type === "password";
            input.type = isHidden ? "text" : "password";
            btn.setAttribute("aria-pressed", isHidden ? "true" : "false");
            btn.setAttribute("aria-label", isHidden ? "Hide password" : "Show password");
            var icon = btn.querySelector("i");
            if (icon) {
                icon.className = isHidden ? "bi bi-eye-slash" : "bi bi-eye";
            }
        });
    });

    document.querySelectorAll("button[data-print]").forEach(function (btn) {
        btn.addEventListener("click", function () {
            window.print();
        });
    });
});
