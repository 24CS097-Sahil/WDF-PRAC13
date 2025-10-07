<?php
// auth.php
session_start();

/*
  SQL to create DB/table (run in phpMyAdmin or MySQL CLI):
  CREATE DATABASE IF NOT EXISTS auth_demo;
  USE auth_demo;
  CREATE TABLE IF NOT EXISTS users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(100) NOT NULL,
    email VARCHAR(150) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
  );
*/

// DB connection (adjust as needed)
$DB_HOST = 'localhost';
$DB_USER = 'root';
$DB_PASS = '';
$DB_NAME = 'prac13';

$conn = new mysqli($DB_HOST, $DB_USER, $DB_PASS, $DB_NAME);
if ($conn->connect_error) {
  die("DB Connection failed: " . $conn->connect_error);
}

// --- Helper functions ---
function clean($v) {
  return htmlspecialchars(trim($v));
}
function setFlash($msg, $type='info'){
  $_SESSION['flash'] = ['msg'=>$msg,'type'=>$type];
}
function getFlash(){
  if(isset($_SESSION['flash'])){ $f=$_SESSION['flash']; unset($_SESSION['flash']); return $f; }
  return null;
}

// --- Simple CAPTCHA: two random numbers ---
if (!isset($_SESSION['captcha_a']) && !isset($_SESSION['captcha_b'])) {
  $_SESSION['captcha_a'] = rand(1,9);
  $_SESSION['captcha_b'] = rand(1,9);
}

// --- Registration handler ---
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action']) && $_POST['action']==='register') {
  // server-side sanitization + validation
  $name = clean($_POST['name'] ?? '');
  $email = clean($_POST['email'] ?? '');
  $pass = $_POST['password'] ?? '';
  $pass2 = $_POST['password2'] ?? '';
  $captcha = clean($_POST['captcha'] ?? '');

  $errors = [];

  if (strlen($name) < 2) $errors[] = "Name must be at least 2 characters.";
  if (!filter_var($email, FILTER_VALIDATE_EMAIL)) $errors[] = "Invalid email.";
  if (strlen($pass) < 6) $errors[] = "Password must be at least 6 characters.";
  if ($pass !== $pass2) $errors[] = "Passwords do not match.";
  // captcha check
  $correct = (int)$_SESSION['captcha_a'] + (int)$_SESSION['captcha_b'];
  if (!is_numeric($captcha) || (int)$captcha !== $correct) $errors[] = "CAPTCHA incorrect.";

  if (empty($errors)) {
    // check if email exists
    $stmt = $conn->prepare("SELECT id FROM users WHERE email = ?");
    $stmt->bind_param("s",$email);
    $stmt->execute();
    $stmt->store_result();
    if ($stmt->num_rows > 0) {
      $errors[] = "Email already registered.";
    }
    $stmt->close();
  }

  if (empty($errors)) {
    // password hashing (PHP native)
    $hash = password_hash($pass, PASSWORD_DEFAULT);
    $stmt = $conn->prepare("INSERT INTO users (name,email,password_hash) VALUES (?,?,?)");
    $stmt->bind_param("sss", $name, $email, $hash);
    if ($stmt->execute()) {
      setFlash("Registration successful. You can now log in.", 'success');
      // reset captcha
      $_SESSION['captcha_a'] = rand(1,9);
      $_SESSION['captcha_b'] = rand(1,9);
      header("Location: ".$_SERVER['PHP_SELF']);
      exit;
    } else {
      $errors[] = "DB error: " . $stmt->error;
    }
    $stmt->close();
  }

  // show errors if any
  if (!empty($errors)) {
    setFlash(implode("<br>", $errors), 'error');
  }
  header("Location: ".$_SERVER['PHP_SELF']);
  exit;
}

// --- Login handler ---
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action']) && $_POST['action']==='login') {
  $email = clean($_POST['email'] ?? '');
  $pass = $_POST['password'] ?? '';
  $errors = [];

  if (!filter_var($email, FILTER_VALIDATE_EMAIL)) $errors[] = "Invalid email.";
  if (empty($pass)) $errors[] = "Password required.";

  if (empty($errors)) {
    $stmt = $conn->prepare("SELECT id, name, password_hash FROM users WHERE email = ?");
    $stmt->bind_param("s",$email);
    $stmt->execute();
    $stmt->store_result();
    if ($stmt->num_rows === 1) {
      $stmt->bind_result($id, $name, $hash);
      $stmt->fetch();
      if (password_verify($pass, $hash)) {
        // login success
        $_SESSION['user'] = ['id'=>$id,'name'=>$name,'email'=>$email];
        setFlash("Welcome, ".htmlspecialchars($name)."!", 'success');
        header("Location: ".$_SERVER['PHP_SELF']);
        exit;
      } else {
        $errors[] = "Incorrect password.";
      }
    } else {
      $errors[] = "No account found with that email.";
    }
    $stmt->close();
  }

  if (!empty($errors)) setFlash(implode("<br>", $errors),'error');
  header("Location: ".$_SERVER['PHP_SELF']);
  exit;
}

// --- Logout handler ---
if (isset($_GET['logout'])) {
  unset($_SESSION['user']);
  setFlash("You have been logged out.", 'info');
  header("Location: ".$_SERVER['PHP_SELF']);
  exit;
}

$flash = getFlash();
?>
<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <title>Simple Auth (Secure) — Red & Black Theme</title>
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <style>
    /* Red & Black theme */
    :root {
      --bg: #0b0b0b;
      --card: #1a1a1a;
      --accent: #d62828;
      --text: #f5f5f5;
      --muted: #cfcfcf;
    }
    body{
      margin:0;
      font-family: "Segoe UI", Tahoma, sans-serif;
      background: linear-gradient(180deg, #000000 0%, #0f0f0f 100%);
      color:var(--text);
      min-height:100vh;
      display:flex;
      align-items:center;
      justify-content:center;
      padding:20px;
    }
    .wrap{
      display:flex;
      gap:20px;
      max-width:980px;
      width:100%;
    }
    .card{
      background:var(--card);
      border-radius:10px;
      padding:18px;
      box-shadow: 0 8px 20px rgba(0,0,0,0.7);
      flex:1;
    }
    h2 { margin:0 0 10px 0; color:var(--accent); }
    label { display:block; font-size:14px; color:var(--muted); margin-top:10px; }
    input[type="text"], input[type="email"], input[type="password"]{
      width:100%; padding:10px; margin-top:6px; border-radius:6px;
      border:1px solid #333; background:#0b0b0b; color:var(--text);
    }
    .btn {
      background:var(--accent); color:white; padding:10px 14px; border:none;
      border-radius:6px; cursor:pointer; margin-top:12px; width:100%;
      font-weight:600;
    }
    .btn:hover { filter:brightness(0.95); }
    .small { font-size:13px; color:var(--muted); margin-top:8px; }
    .flash { padding:10px; border-radius:6px; margin-bottom:10px; }
    .flash.info { background:#111; color:var(--muted); border:1px solid #222; }
    .flash.success { background:#122; color:#cfeee0; border:1px solid #233; }
    .flash.error { background:#2a0b0b; color:#ffd6d6; border:1px solid #5a0b0b; }
    .account { text-align:center; margin-top:12px; color:var(--muted); }
    .logout { background:transparent; color:var(--accent); border:1px dashed #3b3b3b; padding:6px 10px; border-radius:6px; cursor:pointer; }
    .captcha { display:flex; gap:10px; align-items:center; margin-top:8px; }
    .captcha .box { background:#0f0f0f; padding:8px 12px; border-radius:6px; border:1px solid #333; font-weight:700; }
    @media (max-width:820px) {
      .wrap { flex-direction:column; }
    }
  </style>
</head>
<body>

<div class="wrap">
  <!-- Registration Card -->
  <div class="card">
    <h2>Register</h2>

    <?php if ($flash && $flash['type']!=='success' && !isset($_SESSION['user'])): ?>
      <div class="flash <?php echo $flash['type']; ?>"><?php echo $flash['msg']; ?></div>
    <?php endif; ?>

    <form method="post" onsubmit="return validateRegister();">
      <input type="hidden" name="action" value="register">
      <label for="name">Full name</label>
      <input id="name" name="name" type="text" minlength="2" required placeholder="John Doe">

      <label for="email">Email</label>
      <input id="email" name="email" type="email" required placeholder="you@example.com">

      <label for="password">Password</label>
      <input id="password" name="password" type="password" minlength="6" required placeholder="min 6 characters">

      <label for="password2">Confirm password</label>
      <input id="password2" name="password2" type="password" minlength="6" required placeholder="repeat password">

      <div class="captcha">
        <div class="box"><?php echo (int)$_SESSION['captcha_a']; ?> + <?php echo (int)$_SESSION['captcha_b']; ?> = ?</div>
        <input name="captcha" type="text" placeholder="Answer" required style="width:120px;">
      </div>

      <button class="btn" type="submit">Create account</button>
      <div class="small">Passwords are hashed with <code>password_hash()</code>. Inputs validated client+server. CAPTCHA simple math.</div>
    </form>
  </div>

  <!-- Login Card -->
  <div class="card">
    <h2>Login</h2>

    <?php if ($flash && isset($_SESSION['user'])===false): ?>
      <div class="flash <?php echo $flash['type']; ?>"><?php echo $flash['msg']; ?></div>
    <?php endif; ?>

    <?php if (isset($_SESSION['user'])): ?>
      <div class="flash success">Logged in as <strong><?php echo htmlspecialchars($_SESSION['user']['name']); ?></strong></div>
      <div class="account">
        <form method="get" style="display:inline;">
          <button class="logout" name="logout" value="1">Logout</button>
        </form>
      </div>
      <div style="margin-top:12px; color:var(--muted);">
        <strong>Account details</strong><br>
        Name: <?php echo htmlspecialchars($_SESSION['user']['name']); ?><br>
        Email: <?php echo htmlspecialchars($_SESSION['user']['email']); ?><br>
      </div>
    <?php else: ?>
      <form method="post" onsubmit="return validateLogin();">
        <input type="hidden" name="action" value="login">
        <label for="login_email">Email</label>
        <input id="login_email" name="email" type="email" required placeholder="you@example.com">

        <label for="login_password">Password</label>
        <input id="login_password" name="password" type="password" required placeholder="your password">

        <button class="btn" type="submit">Sign in</button>
      </form>
      <div class="small">Uses prepared statements to prevent SQL injection.</div>
    <?php endif; ?>
  </div>
</div>

<script>
  // Client-side regex validation (intermediate extension)
  function validateRegister() {
    const name = document.getElementById('name').value.trim();
    const email = document.getElementById('email').value.trim();
    const p1 = document.getElementById('password').value;
    const p2 = document.getElementById('password2').value;

    const nameRegex = /^[a-zA-Z\s]{2,}$/;
    if (!nameRegex.test(name)) {
      alert('Name: only letters and spaces, min 2 chars.');
      return false;
    }
    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    if (!emailRegex.test(email)) {
      alert('Enter a valid email.');
      return false;
    }
    if (p1.length < 6) {
      alert('Password must be at least 6 chars.');
      return false;
    }
    if (p1 !== p2) {
      alert('Passwords do not match.');
      return false;
    }
    return true;
  }

  function validateLogin() {
    const email = document.getElementById('login_email').value.trim();
    const pass = document.getElementById('login_password').value;
    if (email === '' || pass === '') {
      alert('Email and password required.');
      return false;
    }
    return true;
  }
</script>

<?php
// show flash if present after page content (for login success etc)
if ($flash && isset($_SESSION['user'])) {
  echo '<script>setTimeout(()=>{ alert("'.$flash['msg'].'"); },100);</script>';
}
?>
</body>
</html>



