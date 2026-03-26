import streamlit as st
import pandas as pd
import numpy as np
import hashlib
import matplotlib.pyplot as plt
import base64
from sklearn.preprocessing import LabelEncoder, StandardScaler
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score

# ---------------- LOGIN SYSTEM ----------------
def hash_pass(p):
    return hashlib.sha256(p.encode()).hexdigest()

USERS = {"admin": hash_pass("admin123")}

def login(u, p):
    return u in USERS and USERS[u] == hash_pass(p)

# ---------------- STREAMLIT UI ----------------
st.set_page_config(page_title="AI Insider Threat Detection", layout="wide")

if "logged" not in st.session_state:
    st.session_state.logged = False
if "user" not in st.session_state:
    st.session_state.user = ""

if not st.session_state.logged:
    st.title("🔐 Secure Login")

    with st.form("login"):
        user = st.text_input("Username")
        pwd = st.text_input("Password", type="password")
        submit = st.form_submit_button("Login")

        if submit:
            if login(user, pwd):
                st.session_state.logged = True
                st.session_state.user = user
                st.success("Login Successful")
            else:
                st.error("Invalid Credentials")

    st.stop()

# ---------------- DASHBOARD ----------------
st.title("🛡 AI-Based Insider Threat Detection System")

# Sidebar: account, upload and controls
st.sidebar.markdown("### Account")
st.sidebar.write(f"User: {st.session_state.user}")
if st.sidebar.button("Logout"):
    st.session_state.logged = False
    st.session_state.user = ""
    st.rerun()

# ---------------- Appearance / Background ----------------
# st.sidebar.markdown("---")
# st.sidebar.markdown("### Appearance")
# bg_file = st.sidebar.file_uploader("Upload background image (PNG/JPG)", type=["png", "jpg", "jpeg"]) 


# def _set_background_from_bytes(image_bytes, image_type="png"):
#     try:
#         b64 = base64.b64encode(image_bytes).decode()
#         st.markdown(
#             f"""
#             <style>
#             .stApp {{
#                 background-image: url("data:image/{image_type};base64,{b64}");
#                 background-size: cover;
#                 background-position: center;
#                 background-attachment: fixed;
#             }}
#             </style>
#             """,
#             unsafe_allow_html=True,
#         )
#     except Exception:
#         pass

# default cybersecurity-themed image (royalty-free source)
# default_bg_url = "https://images.unsplash.com/photo-1556157382-97eda2d62296?auto=format&fit=crop&w=1600&q=80"
# if bg_file is not None:
#     try:
#         _set_background_from_bytes(bg_file.read(), image_type=bg_file.type.split('/')[-1] if hasattr(bg_file, 'type') else 'png')
#     except Exception:
#         pass
# elif use_default_bg:
#     st.markdown(
#         f"""
#         <style>
#         .stApp {{
#             background-image: url('{default_bg_url}');
#             background-size: cover;
#             background-position: center;
#             background-attachment: fixed;
#         }}
#         </style>
#         """,
#         unsafe_allow_html=True,
#     )

st.sidebar.markdown("---")
st.sidebar.markdown("### Data & Controls")
# Allow user to increase Streamlit's server upload limit (MB). Default 1024 MB = 1 GB
max_upload_mb = st.sidebar.number_input("Max upload size (MB)", min_value=10, value=1024, step=10,
                                         help="Set server max upload size in megabytes. Some deployments require a server restart.")
try:
    st.set_option('server.maxUploadSize', int(max_upload_mb))
except Exception:
    pass

file = st.sidebar.file_uploader("Upload User Activity Logs (CSV)", type=["csv"] )
# Validate uploaded file size (UploadedFile has .size in bytes)
if file is not None and hasattr(file, 'size'):
    try:
        size_mb = file.size / (1024 * 1024)
        if size_mb > float(max_upload_mb):
            st.sidebar.error(f"Uploaded file is {size_mb:.1f} MB — exceeds limit of {max_upload_mb} MB.")
            file = None
    except Exception:
        pass

rows_display = st.sidebar.number_input("Rows to display (0 = all)", min_value=0, value=10, step=1)
contamination = st.sidebar.slider("Anomaly contamination", min_value=0.01, max_value=0.2, value=0.05, step=0.01)

if not file:
    st.info("Upload a CSV file from the sidebar to start detection.")
else:
    df = pd.read_csv(file)

    # ---------------- PREPROCESSING ----------------
    df = df.dropna()

    encoders = {}
    for col in df.select_dtypes(include=["object"]).columns:
        le = LabelEncoder()
        try:
            df[col] = le.fit_transform(df[col])
            encoders[col] = le
        except Exception:
            pass

    scaler = StandardScaler()
    X = scaler.fit_transform(df)

    # ---------------- MODELS / DETECTION ----------------
    iso = IsolationForest(contamination=contamination, random_state=42)
    anomaly = iso.fit_predict(X)
    df["Anomaly"] = anomaly

    # ---------------- THREAT SCORING ----------------
    # Simple synthetic Threat_Score: higher when anomaly detected
    df["Threat_Score"] = np.where(df["Anomaly"] == -1,
                                  np.random.randint(70, 100, len(df)),
                                  np.random.randint(0, 40, len(df)))

    df["Risk_Level"] = pd.cut(
        df["Threat_Score"],
        bins=[0, 40, 70, 100],
        labels=["Low", "Medium", "High"]
    )

    # ---------------- FOLLOW FLOWCHART: MARK SAFE/THREAT ----------------
    # Determine anomaly boolean then mark user as Threat or Safe
    df["Is_Anomaly"] = df["Anomaly"] == -1
    df["User_Status"] = df["Is_Anomaly"].apply(lambda v: "Threat" if v else "Safe")

    # Find username-like column to show in UI
    user_col = None
    for c in df.columns:
        if any(k in c.lower() for k in ["user", "username", "actor", "employee", "name"]):
            user_col = c
            break

    # Build a user-friendly display column with symbols
    if user_col:
        df["User_Display"] = df[user_col].astype(str) + " — " + df["User_Status"].apply(lambda s: "🚨 Threat" if s == "Threat" else "✅ Safe")
    else:
        df["User_Display"] = df.index.astype(str) + " — " + df["User_Status"].apply(lambda s: "🚨 Threat" if s == "Threat" else "✅ Safe")

    # ---------------- ALERT GENERATION ----------------
    alerts = df[df["User_Status"] == "Threat"].copy()
    if not alerts.empty:
        alerts["Alert_Message"] = alerts.apply(lambda r: f"Anomaly detected (score={int(r['Threat_Score'])})", axis=1)

    # ---------------- DASHBOARD METRICS ----------------
    total = len(df)
    anomalies = int((df["Anomaly"] == -1).sum())
    high_risk = int((df["Risk_Level"] == "High").sum())
    avg_score = float(df["Threat_Score"].mean()) if "Threat_Score" in df.columns else 0.0

    st.subheader("Detection Overview")
    k1, k2, k3, k4 = st.columns(4)
    k1.metric("Total Records", f"{total}")
    k2.metric("Anomalies", f"{anomalies}")
    k3.metric("High Risk", f"{high_risk}")
    k4.metric("Avg Threat Score", f"{avg_score:.1f}")

    # ---------------- ACCURACY / METRICS (if ground-truth provided) ----------------
    # Let user choose a ground-truth column from uploaded data to compute accuracy
    gt_col = None
    try:
        cols = [None] + list(df.columns)
        gt_col = st.sidebar.selectbox("Ground-truth column (optional)", options=cols, index=0)
    except Exception:
        gt_col = None

    def to_binary_series(s):
        # Convert numeric booleans/0-1 to int binary, otherwise map common threat strings
        try:
            if s.dtype.kind in "biufc":
                return (s.astype(int) != 0).astype(int)
        except Exception:
            pass
        s_str = s.astype(str).str.lower()
        return s_str.map(lambda x: 1 if any(t in x for t in ["threat", "anomaly", "malicious", "attack", "1", "true", "yes"]) else 0)

    if gt_col and gt_col in df.columns:
        try:
            y_true = to_binary_series(df[gt_col])
            y_pred = df["Is_Anomaly"].astype(int)

            acc = accuracy_score(y_true, y_pred)
            prec = precision_score(y_true, y_pred, zero_division=0)
            rec = recall_score(y_true, y_pred, zero_division=0)
            f1 = f1_score(y_true, y_pred, zero_division=0)

            m1, m2, m3, m4 = st.columns(4)
            # m1.metric("Accuracy", f"{acc:.3f}")
            # m2.metric("Precision", f"{prec:.3f}")
            # m3.metric("Recall", f"{rec:.3f}")
            # m4.metric("F1 Score", f"{f1:.3f}")
            m1.metric("Accuracy", f"{acc * 100:.2f}%")
            m2.metric("Precision", f"{prec * 100:.2f}%")
            m3.metric("Recall", f"{rec * 100:.2f}%")
            m4.metric("F1 Score", f"{f1 * 100:.2f}%")
        except Exception:
            st.warning("Could not compute metrics for selected ground-truth column.")

    # ---------------- VISUALIZATION ----------------
    st.subheader("Risk Distribution")
    try:
        import plotly.express as px
        fig = px.histogram(df, x="Risk_Level", color="Risk_Level", title="Risk Level Distribution")
        st.plotly_chart(fig, width='stretch')
    except Exception:
        fig, ax = plt.subplots()
        df["Risk_Level"].value_counts().plot(kind="bar", ax=ax)
        st.pyplot(fig)

    # ---------------- ALERTS / DETAILED VIEW (flow: mark -> alert -> update) ----------------
    threats = df[df["User_Status"] == "Threat"]
    st.subheader("🚨 Alerts & High-Risk Users")
    if len(threats) > 0:
        st.error(f"{len(threats)} Insider Threats Detected!")
        with st.expander("Show Alerts", expanded=False):
            # show user display first if available
            tdisp = threats.copy()
            if "User_Display" in tdisp.columns:
                cols = ["User_Display"] + [c for c in tdisp.columns if c != "User_Display"]
                tdisp = tdisp[cols]
            # include the alert message if generated
            if "Alert_Message" in tdisp.columns:
                cols = [c for c in tdisp.columns if c in ["User_Display", "Alert_Message"]] + [c for c in tdisp.columns if c not in ["User_Display", "Alert_Message"]]
                tdisp = tdisp[cols]
            st.dataframe(tdisp)

        # allow exporting alerts
        try:
            csv_bytes = tdisp.to_csv(index=False).encode("utf-8")
            st.download_button("Download Alerts CSV", csv_bytes, file_name="alerts.csv", mime="text/csv")
        except Exception:
            pass
    else:
        st.success("No Insider Threats Detected")

    # Also surface Safe users for quick review
    safe = df[df["User_Status"] == "Safe"]
    st.subheader("✅ Safe Users")
    st.info(f"{len(safe)} users marked safe")
    with st.expander("Show Safe Users", expanded=False):
        sdisp = safe.copy()
        if "User_Display" in sdisp.columns:
            cols = ["User_Display"] + [c for c in sdisp.columns if c != "User_Display"]
            sdisp = sdisp[cols]
        if rows_display == 0:
            st.dataframe(sdisp)
        else:
            st.dataframe(sdisp.head(rows_display))

    # ---------------- DATA TABLES ----------------
    st.subheader("Detection Results")
    with st.expander("View Detection Results", expanded=True):
        # show detection results with status symbols up front
        results_df = df.copy()
        if "User_Display" in results_df.columns:
            cols = ["User_Display"] + [c for c in results_df.columns if c != "User_Display"]
            results_df = results_df[cols]

        if rows_display == 0:
            st.dataframe(results_df)
        else:
            st.dataframe(results_df.head(rows_display))

   
