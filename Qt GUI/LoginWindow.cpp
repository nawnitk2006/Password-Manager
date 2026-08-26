#include "LoginWindow.h"

#include "Dashboard.h"

#include "../Database/Database.h"
#include "../Authentication/Authentication.h"

#include <QVBoxLayout>
#include <QLineEdit>
#include <QPushButton>
#include <QLabel>
#include <QMessageBox>


// ============================================================
// Constructor
// ============================================================

LoginWindow::LoginWindow(
    Database* database,
    Authentication* authentication,
    QWidget* parent
)
    : QWidget(parent),
      database(database),
      authentication(authentication),
      dashboard(nullptr),
      createMode(false)
{
    setupUI();

    if (database->hasMasterPassword())
    {
        showLoginMode();
    }
    else
    {
        showCreateMode();
    }
}


// ============================================================
// Setup UI
// ============================================================

void LoginWindow::setupUI()
{
    titleLabel = new QLabel(
        "Password Manager"
    );

    titleLabel->setAlignment(
        Qt::AlignCenter
    );

    titleLabel->setStyleSheet(
        "font-size: 26px;"
        "font-weight: bold;"
    );


    messageLabel = new QLabel();

    messageLabel->setAlignment(
        Qt::AlignCenter
    );


    passwordLabel = new QLabel(
        "Master Password"
    );


    passwordInput = new QLineEdit();

    passwordInput->setEchoMode(
        QLineEdit::Password
    );

    passwordInput->setPlaceholderText(
        "Enter master password"
    );


    confirmPasswordLabel = new QLabel(
        "Confirm Password"
    );


    confirmPasswordInput = new QLineEdit();

    confirmPasswordInput->setEchoMode(
        QLineEdit::Password
    );

    confirmPasswordInput->setPlaceholderText(
        "Confirm master password"
    );


    actionButton = new QPushButton(
        "Login"
    );


    switchButton = new QPushButton(
        "Create New Master Password"
    );


    QVBoxLayout* layout =
        new QVBoxLayout(this);

    layout->setSpacing(12);

    layout->addWidget(titleLabel);

    layout->addWidget(messageLabel);

    layout->addWidget(passwordLabel);

    layout->addWidget(passwordInput);

    layout->addWidget(confirmPasswordLabel);

    layout->addWidget(confirmPasswordInput);

    layout->addWidget(actionButton);

    layout->addWidget(switchButton);


    // --------------------------------------------------------
    // Main action button
    // --------------------------------------------------------

    connect(
        actionButton,
        &QPushButton::clicked,
        this,
        [this]()
        {
            if (createMode)
            {
                handleCreateMasterPassword();
            }
            else
            {
                handleLogin();
            }
        }
    );


    // --------------------------------------------------------
    // Login / Create mode switch
    // --------------------------------------------------------

    connect(
        switchButton,
        &QPushButton::clicked,
        this,
        &LoginWindow::handleSwitchMode
    );


    setLayout(layout);

    setWindowTitle(
        "Password Manager"
    );

    resize(450, 350);
}


// ============================================================
// Login mode
// ============================================================

void LoginWindow::showLoginMode()
{
    createMode = false;

    titleLabel->setText(
        "Welcome Back"
    );

    messageLabel->setText(
        "Enter your master password."
    );

    confirmPasswordLabel->hide();

    confirmPasswordInput->hide();

    actionButton->setText(
        "Login"
    );

    switchButton->setText(
        "Create New Master Password"
    );

    passwordInput->clear();

    confirmPasswordInput->clear();

    passwordInput->setFocus();
}


// ============================================================
// Create-password mode
// ============================================================

void LoginWindow::showCreateMode()
{
    createMode = true;

    titleLabel->setText(
        "Create Master Password"
    );

    messageLabel->setText(
        "Create a strong master password."
    );

    confirmPasswordLabel->show();

    confirmPasswordInput->show();

    actionButton->setText(
        "Create Password"
    );

    switchButton->setText(
        "Back to Login"
    );

    passwordInput->clear();

    confirmPasswordInput->clear();

    passwordInput->setFocus();
}


// ============================================================
// Handle Login / Create mode switch
// ============================================================

void LoginWindow::handleSwitchMode()
{
    if (createMode)
    {
        showLoginMode();
    }
    else
    {
        showCreateMode();
    }
}


// ============================================================
// Handle login
// ============================================================

void LoginWindow::handleLogin()
{
    QString password =
        passwordInput->text();


    if (password.isEmpty())
    {
        QMessageBox::warning(
            this,
            "Login Failed",
            "Please enter your master password."
        );

        return;
    }


    // --------------------------------------------------------
    // Load saved authentication data
    // --------------------------------------------------------

    QByteArray salt;

    QByteArray verificationHash;


    if (!database->loadMasterPasswordData(
            salt,
            verificationHash))
    {
        QMessageBox::critical(
            this,
            "Error",
            "Unable to load authentication data."
        );

        return;
    }


    authentication->setStoredData(
        salt,
        verificationHash
    );


    // --------------------------------------------------------
    // Verify master password
    // --------------------------------------------------------

    if (!authentication->verifyMasterPassword(
            password))
    {
        QMessageBox::warning(
            this,
            "Login Failed",
            "Incorrect master password."
        );

        passwordInput->clear();

        return;
    }


    // --------------------------------------------------------
    // Set encryption key
    // --------------------------------------------------------

    database->setEncryptionKey(
        authentication->getEncryptionKey()
    );


    // --------------------------------------------------------
    // Successful login
    // --------------------------------------------------------

    QMessageBox::information(
        this,
        "Login Successful",
        "Master password verified successfully."
    );


    // --------------------------------------------------------
    // Prevent duplicate Dashboard
    // --------------------------------------------------------

    if (dashboard != nullptr)
    {
        dashboard->close();

        dashboard = nullptr;
    }


    // --------------------------------------------------------
    // Create Dashboard
    // --------------------------------------------------------

    dashboard = new Dashboard(
        database
    );


    dashboard->setAttribute(
        Qt::WA_DeleteOnClose,
        false
    );


    // --------------------------------------------------------
    // Listen for Dashboard Lock
    // --------------------------------------------------------

    connect(
        dashboard,
        &Dashboard::logoutRequested,
        this,
        &LoginWindow::handleLogout
    );


    dashboard->show();


    // Hide LoginWindow while Dashboard is open.
    hide();
}


// ============================================================
// Handle create master password
// ============================================================

void LoginWindow::handleCreateMasterPassword()
{
    if (database->hasMasterPassword())
    {
        showLoginMode();

        return;
    }


    QString password =
        passwordInput->text();


    QString confirmPassword =
        confirmPasswordInput->text();


    // --------------------------------------------------------
    // Validate password
    // --------------------------------------------------------

    if (password.isEmpty())
    {
        QMessageBox::warning(
            this,
            "Invalid Password",
            "Password cannot be empty."
        );

        return;
    }


    if (password != confirmPassword)
    {
        QMessageBox::warning(
            this,
            "Password Mismatch",
            "The passwords do not match."
        );

        return;
    }


    if (password.length() < 8)
    {
        QMessageBox::warning(
            this,
            "Weak Password",
            "Use at least 8 characters."
        );

        return;
    }


    // --------------------------------------------------------
    // Create master password
    // --------------------------------------------------------

    if (!authentication->createMasterPassword(
            password))
    {
        QMessageBox::critical(
            this,
            "Error",
            "Failed to create master password."
        );

        return;
    }


    // --------------------------------------------------------
    // Save authentication data
    // --------------------------------------------------------

    if (!database->saveMasterPasswordData(
            authentication->getSalt(),
            authentication->getVerificationHash()))
    {
        QMessageBox::critical(
            this,
            "Error",
            "Failed to save master password."
        );

        return;
    }


    // --------------------------------------------------------
    // Set encryption key
    // --------------------------------------------------------

    database->setEncryptionKey(
        authentication->getEncryptionKey()
    );


    QMessageBox::information(
        this,
        "Success",
        "Master password created successfully."
    );


    passwordInput->clear();

    confirmPasswordInput->clear();


    // Go back to Login.
    showLoginMode();
}


// ============================================================
// Handle logout / Lock
// ============================================================

void LoginWindow::handleLogout()
{
    // --------------------------------------------------------
    // Clear Dashboard pointer
    // --------------------------------------------------------

    dashboard = nullptr;


    // --------------------------------------------------------
    // Clear password input
    // --------------------------------------------------------

    passwordInput->clear();

    confirmPasswordInput->clear();


    // --------------------------------------------------------
    // Make sure we're in Login mode
    // --------------------------------------------------------

    showLoginMode();


    // --------------------------------------------------------
    // Show LoginWindow again
    // --------------------------------------------------------

    show();

    raise();

    activateWindow();
}