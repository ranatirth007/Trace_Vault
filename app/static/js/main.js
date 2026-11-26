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
});
