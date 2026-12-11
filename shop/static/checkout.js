// LAB-CHECKOUT-JS-V1
// 決済ページ（デモ）の入力内容を同じサイトの注文 API へ送るだけの教材用スクリプト。
document.addEventListener("DOMContentLoaded", function () {
  var form = document.getElementById("checkout-form");
  if (!form) {
    return;
  }
  form.addEventListener("submit", function (ev) {
    ev.preventDefault();
    var data = {};
    new FormData(form).forEach(function (value, key) {
      data[key] = key === "quantity" ? Number(value) : value;
    });
    fetch("/shop/api/checkout", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(data)
    }).then(function (res) {
      document.getElementById("result").textContent = res.ok ? "注文を受け付けました（デモ）" : "注文に失敗しました（デモ）";
    });
  });
});
