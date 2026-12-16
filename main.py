from cryptography.fernet import Fernet, InvalidToken
import streamlit as st
import psycopg as psy
from argon2 import PasswordHasher
from argon2.exceptions import VerificationError


st.set_page_config(page_title="File Locker", page_icon="🔐")
st.title("File Locker")

try:
    fernet_key = st.secrets.get("FERNET_KEY")
    if not fernet_key:
        local_postgres_secrets = st.secrets.get("postgres")
        if local_postgres_secrets:
            fernet_key = local_postgres_secrets.get("FERNET_KEY")
    if not fernet_key:
        raise KeyError("FERNET_KEY")
    cipher = Fernet(fernet_key.encode("utf-8"))
except Exception:
    st.error("Add a valid FERNET_KEY to Streamlit Secrets before using the app.")
    st.stop()


def get_connection():
    database_url = st.secrets.get("DATABASE_URL")
    if database_url:
        return psy.connect(database_url)

    postgres_settings = st.secrets.get("postgres")
    if postgres_settings:
        connection_settings = {
            name: value
            for name, value in postgres_settings.items()
            if name != "FERNET_KEY"
        }
        return psy.connect(**connection_settings)

    raise RuntimeError("Set DATABASE_URL or a [postgres] section in Streamlit Secrets.")


def initialize_database():
    with get_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    username TEXT PRIMARY KEY,
                    password TEXT NOT NULL
                )
                """
            )
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS file_records (
                    file_id BIGSERIAL PRIMARY KEY,
                    username TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
                    file_name TEXT NOT NULL,
                    operation TEXT NOT NULL,
                    file_data BYTEA NOT NULL,
                    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
            cursor.execute(
                """
                CREATE INDEX IF NOT EXISTS file_records_user_created_idx
                ON file_records (username, created_at DESC)
                """
            )


try:
    initialize_database()
except Exception:
    st.error(
        "Could not connect to PostgreSQL. Check DATABASE_URL in Streamlit Cloud "
        "Secrets, or the [postgres] settings in your local secrets.toml."
    )
    st.stop()


password_hasher = PasswordHasher()

if "username" not in st.session_state:
    st.session_state.username = None

if st.session_state.username is None:
    signup_tab, login_tab = st.tabs(["Create account", "Log in"])

    with signup_tab:
        with st.form("signup_form"):
            st.subheader("Create an account")
            signup_username = st.text_input("Username").strip()
            signup_password = st.text_input("Password", type="password")
            confirm_password = st.text_input("Confirm password", type="password")
            signup_submitted = st.form_submit_button("Create account")

        if signup_submitted:
            if not signup_username or not signup_password or not confirm_password:
                st.error("Fill in all three fields.")
            elif signup_password != confirm_password:
                st.error("The passwords do not match.")
            else:
                password_hash = password_hasher.hash(signup_password)
                try:
                    with get_connection() as connection:
                        with connection.cursor() as cursor:
                            cursor.execute(
                                "INSERT INTO users (username, password) VALUES (%s, %s)",
                                (signup_username, password_hash),
                            )
                except psy.errors.UniqueViolation:
                    st.error("That username already exists. Choose another one.")
                except psy.Error:
                    st.error("I could not create the account. Check the database connection.")
                else:
                    st.success("Account created. Select the Log in tab to sign in.")

    with login_tab:
        with st.form("login_form"):
            st.subheader("Log in")
            login_username = st.text_input("Username", key="login_username").strip()
            login_password = st.text_input(
                "Password", type="password", key="login_password"
            )
            login_submitted = st.form_submit_button("Log in")

        if login_submitted:
            if not login_username or not login_password:
                st.error("Enter your username and password.")
            else:
                try:
                    with get_connection() as connection:
                        with connection.cursor() as cursor:
                            cursor.execute(
                                "SELECT password FROM users WHERE username = %s",
                                (login_username,),
                            )
                            user_row = cursor.fetchone()
                except psy.Error:
                    st.error("I could not check the account. Check the database connection.")
                else:
                    if user_row is None:
                        st.error("Invalid username or password.")
                    else:
                        try:
                            password_hasher.verify(user_row[0], login_password)
                        except VerificationError:
                            st.error("Invalid username or password.")
                        else:
                            st.session_state.username = login_username
                            st.rerun()

    st.stop()


account_column, logout_column = st.columns([4, 1])
account_column.caption(f"Signed in as {st.session_state.username}")
if logout_column.button("Log out"):
    st.session_state.username = None
    st.session_state.pop("decrypted_download", None)
    st.session_state.pop("decrypted_name", None)
    st.rerun()


encrypt_tab, decrypt_tab = st.tabs(["Encrypt a file", "Decrypt a file"])

with encrypt_tab:
    st.write("Choose a file from your device. The encrypted copy will be saved in your locker.")
    with st.form("encrypt_file_form"):
        uploaded_file = st.file_uploader("File to encrypt", key="encrypt_upload")
        encrypt_submitted = st.form_submit_button("Encrypt and save")

    if encrypt_submitted:
        if uploaded_file is None:
            st.error("Choose a file first.")
        else:
            original_name = uploaded_file.name.replace("\\", "/").split("/")[-1]
            encrypted_bytes = cipher.encrypt(uploaded_file.getvalue())
            stored_name = f"encrypted.{original_name}"

            try:
                with get_connection() as connection:
                    with connection.cursor() as cursor:
                        cursor.execute(
                            """
                            INSERT INTO file_records
                                (username, file_name, operation, file_data)
                            VALUES (%s, %s, %s, %s)
                            """,
                            (
                                st.session_state.username,
                                stored_name,
                                "encrypted",
                                encrypted_bytes,
                            ),
                        )
            except psy.Error:
                st.error("I could not save the encrypted file. Check PostgreSQL.")
            else:
                st.success("Encrypted file saved in your locker.")


with decrypt_tab:
    st.write("Upload an encrypted file you downloaded from your locker.")
    with st.form("decrypt_file_form"):
        encrypted_upload = st.file_uploader(
            "Encrypted file to decrypt", key="decrypt_upload"
        )
        decrypt_submitted = st.form_submit_button("Decrypt")

    if decrypt_submitted:
        if encrypted_upload is None:
            st.error("Choose an encrypted file first.")
        else:
            try:
                decrypted_bytes = cipher.decrypt(encrypted_upload.getvalue())
            except InvalidToken:
                st.error("I could not decrypt this file with the current key.")
            else:
                encrypted_name = encrypted_upload.name.replace("\\", "/").split("/")[-1]
                if encrypted_name.startswith("encrypted."):
                    download_name = encrypted_name[len("encrypted.") :]
                elif encrypted_name.endswith(".locked"):
                    download_name = encrypted_name[: -len(".locked")]
                else:
                    download_name = encrypted_name

                st.session_state.decrypted_download = decrypted_bytes
                st.session_state.decrypted_name = download_name
                st.success("File decrypted. Download the decrypted copy below.")

    if "decrypted_download" in st.session_state:
        st.download_button(
            "Download decrypted file",
            data=st.session_state.decrypted_download,
            file_name=st.session_state.decrypted_name,
            mime="application/octet-stream",
            key="download_decrypted",
        )


st.subheader("Saved encrypted files")

try:
    with get_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT file_id, file_name, file_data, created_at
                FROM file_records
                WHERE username = %s AND operation = %s
                ORDER BY created_at DESC, file_id DESC
                """,
                (st.session_state.username, "encrypted"),
            )
            saved_files = cursor.fetchall()
except psy.Error:
    st.error("I could not load your saved files. Check PostgreSQL.")
else:
    if not saved_files:
        st.info("You have not saved any encrypted files yet.")
    else:
        for file_id, file_name, file_data, created_at in saved_files:
            details_column, download_column = st.columns([4, 1])
            details_column.write(file_name)
            details_column.caption(created_at.strftime("%Y-%m-%d %H:%M UTC"))
            download_column.download_button(
                "Download",
                data=bytes(file_data),
                file_name=file_name,
                mime="application/octet-stream",
                key=f"download_encrypted_{file_id}",
            )
