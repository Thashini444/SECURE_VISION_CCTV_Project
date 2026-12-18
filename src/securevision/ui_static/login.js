"use strict";
(function () {
  var form = document.getElementById("login-form");
  var input = document.getElementById("token-input");
  var button = document.getElementById("submit");
  var error = document.getElementById("error");
  var notice = document.getElementById("notice");

  if (window.location.hash === "#expired") {
    notice.textContent = "Your session ended. Please sign in again.";
    notice.hidden = false;
  }

  function fail(message) {
    error.textContent = message;
    error.hidden = false;
    button.disabled = false;
  }

  form.addEventListener("submit", function (event) {
    event.preventDefault();
    error.hidden = true;
    var value = input.value;
    input.value = ""; // the secret is cleared from the page as soon as it is submitted
    if (!value) {
      fail("Enter your access token.");
      return;
    }
    button.disabled = true;
    fetch("/ui/login", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", "Accept": "application/json" },
      body: JSON.stringify({ token: value })
    }).then(function (response) {
      value = null;
      if (response.status === 200) {
        window.location.replace("/dashboard");
      } else if (response.status === 401) {
        fail("Sign-in failed. Check the token and try again.");
      } else {
        fail("Sign-in is unavailable right now.");
      }
    }).catch(function () {
      value = null;
      fail("Sign-in is unavailable right now.");
    });
  });
})();
