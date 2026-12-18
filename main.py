from cryptography.fernet import Fernet, InvalidToken
import streamlit as st
import time
import psycopg as psy
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError



st.set_page_config(page_title="File Locker", page_icon="🔐")

key = Fernet(st.secrets["FERNET_KEY"].encode())

def scramble_user(username: str) -> str:
    return key.encrypt(username.encode()).decode()

def unscramble_user(token: str) -> str | None:
    try:
        return key.decrypt(token.encode()).decode()
    except InvalidToken:
        return None



st.title("File Locker")

if "login_signin" not in st.session_state:
    st.session_state.login_signin = True
if "signin_form" not in st.session_state:
    st.session_state.signin_form = False
if "login_form" not in st.session_state:
    st.session_state.login_form  = False
if "main" not in st.session_state:
    st.session_state.main = False
if "encrypt" not in st.session_state:
    st.session_state.encrypt  = False
    st.session_state.decrypted_download_btn  = False
if "decrypt" not in st.session_state:
    st.session_state.decrypt  = False
if "username" not in st.session_state:
    st.session_state.username = None
if "add_file" not in st.session_state:
    st.session_state.add_file = False


if not st.session_state.username and "session" in st.query_params:
    restored_user = unscramble_user(st.query_params["session"])
    if restored_user:
        st.session_state.username = restored_user
        st.session_state.login_signin = False
        st.session_state.main = True
        if st.query_params.get("mode") == "encrypt":
            st.session_state.encrypt = True
            st.session_state.decrypt = False
        elif st.query_params.get("mode") == "decrypt":
            st.session_state.decrypt = True
            st.session_state.encrypt = False
    else:
        st.query_params.clear()


password_hasher = PasswordHasher()
def password_hash(password):
    return password_hasher.hash(password)


if st.session_state.login_signin:
############################################### SIGN UP ###########################################
    st.subheader("Create An an account")
    if st.button("Sign In"):
        st.session_state.login_form = False
        st.session_state.signin_form = True
        st.rerun()

    if st.session_state.signin_form:
        if st.button("❌ Cancel"):
            st.session_state.signin_form = False
            st.rerun()

        with st.form("Sign in Form"):
            st.write("Create An Account")
            username = st.text_input("Username  (required)").strip()
            password = st.text_input("Password  (required)", type="password")
            confirm_password = st.text_input("Confirm Password  (required)", type="password")

            submitted = st.form_submit_button("Sign In")

            if submitted:
                if not username or not password or not confirm_password:
                    st.error("Do not leave the required inputs empty")

                elif password != confirm_password:
                    st.error("Password confirmation failed")

                else:
                    password = password_hash(password)

                    try:
                        with psy.connect(**st.secrets["postgres"]) as connection:
                            with connection.cursor() as cursor:
                                cursor.execute(
                                    "INSERT INTO users (username, password) VALUES (%s, %s)",
                                    (username, password),
                                )

                    except psy.errors.UniqueViolation:
                        st.error("That username already exists. Choose another one.")

                    except psy.Error as e:
                        st.error(f"Database error: {e}")

                    else:
                        st.toast("Account created successfully.", duration=2)
                        st.session_state.signin_form = False
                        st.rerun()



############################################### LOG IN ###########################################
    st.write("")
    st.write("")
    st.write("")
    st.subheader("Log Into Your Account")
    if st.button("Log In"):
        st.session_state.signin_form = False
        st.session_state.login_form = True
        st.rerun()

    if st.session_state.login_form:
        if st.button("❌ Cancel"):
            st.session_state.login_form = False
            st.rerun()

        with st.form("Log in Form"):
            st.write("Log Into Your Account")
            logged_username = st.text_input("Username").strip()
            logged_password = st.text_input("Password", type="password")
            submitted= st.form_submit_button("Log In")

            if submitted:
                if not logged_username or not logged_password:
                    st.error("Enter your username and password.")

                else:
                    try:
                        with psy.connect(**st.secrets["postgres"]) as connection:
                            with connection.cursor() as cursor:
                                cursor.execute(
                                    "SELECT password FROM users WHERE username = %s",
                                    (logged_username,),
                                )
                                user_row = cursor.fetchone()

                    except psy.Error:
                        st.error("I could not check the account. Check PostgreSQL.")

                    else:
                        if user_row is None:
                            st.error("Invalid username or password.")

                        else:
                            try:
                                password_hasher.verify(user_row[0], logged_password)

                            except VerifyMismatchError:
                                st.error("Invalid username or password.")

                            else:
                                st.session_state.username = logged_username
                                st.query_params["session"] = scramble_user(logged_username)
                                st.session_state.login_signin = False
                                st.session_state.main = True
                                st.rerun()




#############################################  ENCRYPTION & DECRYPTION SECTION     ##############################################
if st.session_state.main:
    if st.button("Encrypt A File"):
        st.session_state.decrypt = False
        st.session_state.encrypt = True
        st.query_params["mode"] = "encrypt"
        st.rerun()

    if st.session_state.encrypt:
        if st.button("❌ Cancel"):
            st.session_state.encrypt = False
            st.query_params.pop("mode", None)
            st.rerun()
        
        with st.form("Encrypt File"):
            st.write("Encrypt A File")
            file_name = st.text_input("File Name")

            col1, col2 = st.columns(2)
            with col1:
                uploaded_file = st.file_uploader("Upload A File", key="encrypt_uploader")
            with col2:
                file_path = st.text_input("Or Put The File Path")

            if st.form_submit_button("Encrypt"):
                if not file_name:
                    st.toast("Enter the file name", duration=2)
                elif not uploaded_file and not file_path:
                    st.toast("Upload a file or enter the file path.", duration=2)

                else:
                    try:
                        if uploaded_file is not None:
                            plain_file = uploaded_file.read()
                        else:
                            with open(file_path.strip(), "rb") as source_file:
                                plain_file = source_file.read()

                        encrypted_file = key.encrypt(plain_file)

                        with psy.connect(**st.secrets["postgres"]) as connection:
                            with connection.cursor() as cursor:
                                cursor.execute(
                                    """
                                    INSERT INTO file_records
                                        (username, file_name, operation, file_data)
                                    VALUES (%s, %s, %s, %s)
                                    """,
                                    (
                                        st.session_state.username,
                                        f"encrypted.{file_name}",
                                        "encrypted",
                                        encrypted_file,
                                    ),
                                )

                        success = st.success("File encrypted successfully")
                        time.sleep(1)
                        success.empty()
                        st.session_state.encrypt = False
                        st.query_params.pop("mode", None)
                        st.rerun()
                    except psy.Error:
                        st.error("I could not save the encrypted file. Check PostgreSQL.")
                    except FileNotFoundError:
                        st.error(f"'{file_path}' : Not Found. Check the Path")
                    except PermissionError:
                        st.error("That path may be a folder. Enter the path to a file.")


    st.write("")
    st.write("")
    st.write("")
    st.write("")
    if st.button("Decrypt A File"):
        st.session_state.encrypt = False
        st.session_state.decrypted_download_btn = False
        st.session_state.decrypt = True
        st.query_params["mode"] = "decrypt"
        st.rerun()

    if st.session_state.decrypt:
        if st.button("❌ Cancel"):
            st.session_state.decrypt = False
            st.query_params.pop("mode", None)
            st.rerun()

        with st.form("Decrypt File"):
            st.write("Decrypt A File")

            file_name = st.text_input("File Name")

            col1, col2 = st.columns(2)
            with col1:
                uploaded_file = st.file_uploader("Upload A File", key="decrypt_uploader")
            with col2:
                file_path = st.text_input("Or Put The File Path")

            submitted = st.form_submit_button("Decrypt")

            if submitted:
                if not file_name:
                    st.toast("Put the file name")
                            
                elif not uploaded_file and not file_path:
                    st.toast("Upload a file or enter the file path")

                else:
                    try:
                        if uploaded_file is not None:
                            encrypted_bytes = uploaded_file.read()
                        else:
                            with open(file_path.strip(), "rb") as encrypted_source:
                                encrypted_bytes = encrypted_source.read()

                        decrypted_file = key.decrypt(encrypted_bytes)

                        with psy.connect(**st.secrets["postgres"]) as connection:
                            with connection.cursor() as cursor:
                                cursor.execute(
                                    """
                                    INSERT INTO file_records
                                        (username, file_name, operation, file_data)
                                    VALUES (%s, %s, %s, %s)
                                    """,
                                    (
                                        st.session_state.username,
                                        f"decrypted.{file_name}",
                                        "decrypted",
                                        decrypted_file,
                                    ),
                                )

                        success = st.success("File decrypted successfully")
                        time.sleep(1)
                        success.empty()
                        st.session_state.decrypt = False
                        st.query_params.pop("mode", None)
                        st.rerun()
                    except FileNotFoundError:
                        st.error("I couldn't find that file. Check the path.")
                    except PermissionError:
                        st.error("That path may be a folder. Enter the path to a file.")
                    except InvalidToken:
                        st.error("I couldn't decrypt this file. Check that it was encrypted " "with this key and hasn't been changed.")
                    except psy.Error:
                        st.error("I could not save the decrypted file. Check PostgreSQL.")


    st.subheader("Saved files")

    try:
        with psy.connect(**st.secrets["postgres"]) as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    """
                    SELECT file_id, file_name, operation, file_data, created_at
                    FROM file_records
                    WHERE username = %s
                    ORDER BY created_at DESC, file_id DESC
                    """,
                    (st.session_state.username,),
                )
                saved_files = cursor.fetchall()

    except psy.Error:
        st.error("I could not load your saved files. Check PostgreSQL.")

    else:
        if not saved_files:
            st.info("You have not saved any files yet.")

        else:
            for index, file_record in enumerate(saved_files, start=1):
                file_id, file_name, operation, file_data, created_at = file_record

                details_column, download_column = st.columns([4, 1])

                details_column.write(
                    f"{index}.)  {file_name}  ·  {operation} · {created_at}"
                )

                download_column.download_button(
                    "Download",
                    data=file_data,
                    file_name=file_name,
                    key=f"download_{file_id}",
                )

    st.write("")
    _, logout_col = st.columns([6, 1])

    with logout_col:
        if st.button("Log Out", use_container_width=True):
            st.query_params.clear()
            st.session_state.username = None
            st.session_state.main = False
            st.session_state.encrypt = False
            st.session_state.decrypt = False
            st.session_state.login_signin = True
            st.rerun()