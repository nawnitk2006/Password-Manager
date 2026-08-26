#include "Dashboard.h"

#include "../Database/Database.h"
#include "../PasswordEntry/PasswordEntry.h"

#include <QVBoxLayout>
#include <QLineEdit>
#include <QPushButton>
#include <QTableWidget>
#include <QHeaderView>
#include <QLabel>
#include <QMessageBox>


// ============================================================
// Constructor
// ============================================================

Dashboard::Dashboard(
    Database* database,
    QWidget* parent
)
    : QWidget(parent),
      database(database)
{
    setupUI();

    loadPasswords();
}


// ============================================================
// Setup UI
// ============================================================

void Dashboard::setupUI()
{
    QLabel* titleLabel =
        new QLabel(
            "Password Manager"
        );


    titleLabel->setAlignment(
        Qt::AlignCenter
    );


    titleLabel->setStyleSheet(
        "font-size: 26px;"
        "font-weight: bold;"
    );


    // --------------------------------------------------------
    // Website
    // --------------------------------------------------------

    websiteInput =
        new QLineEdit();

    websiteInput->setPlaceholderText(
        "Website"
    );


    // --------------------------------------------------------
    // Username
    // --------------------------------------------------------

    usernameInput =
        new QLineEdit();

    usernameInput->setPlaceholderText(
        "Username / Email"
    );


    // --------------------------------------------------------
    // Password
    // --------------------------------------------------------

    passwordInput =
        new QLineEdit();

    passwordInput->setPlaceholderText(
        "Password"
    );


    passwordInput->setEchoMode(
        QLineEdit::Password
    );


    // --------------------------------------------------------
    // Add button
    // --------------------------------------------------------

    addButton =
        new QPushButton(
            "Add Password"
        );


    // --------------------------------------------------------
    // Lock button
    // --------------------------------------------------------

    lockButton =
        new QPushButton(
            "Lock"
        );


    // --------------------------------------------------------
    // Password table
    // --------------------------------------------------------

    passwordTable =
        new QTableWidget();


    passwordTable->setColumnCount(3);


    passwordTable->setHorizontalHeaderLabels(
        {
            "Website",
            "Username",
            "Status"
        }
    );


    passwordTable->horizontalHeader()
        ->setStretchLastSection(true);


    passwordTable->setSelectionBehavior(
        QAbstractItemView::SelectRows
    );


    passwordTable->setEditTriggers(
        QAbstractItemView::NoEditTriggers
    );


    // --------------------------------------------------------
    // Main layout
    // --------------------------------------------------------

    QVBoxLayout* layout =
        new QVBoxLayout(this);


    layout->setSpacing(12);


    layout->addWidget(
        titleLabel
    );


    layout->addWidget(
        websiteInput
    );


    layout->addWidget(
        usernameInput
    );


    layout->addWidget(
        passwordInput
    );


    layout->addWidget(
        addButton
    );


    layout->addWidget(
        passwordTable
    );


    layout->addWidget(
        lockButton
    );


    // --------------------------------------------------------
    // Signals
    // --------------------------------------------------------

    connect(
        addButton,
        &QPushButton::clicked,
        this,
        &Dashboard::addPassword
    );


    connect(
        lockButton,
        &QPushButton::clicked,
        this,
        &Dashboard::lock
    );


    setLayout(layout);


    setWindowTitle(
        "Password Manager - Dashboard"
    );


    resize(
        700,
        500
    );
}


// ============================================================
// Add password
// ============================================================

void Dashboard::addPassword()
{
    QString website =
        websiteInput->text().trimmed();


    QString username =
        usernameInput->text().trimmed();


    QString password =
        passwordInput->text();


    // --------------------------------------------------------
    // Validate input
    // --------------------------------------------------------

    if (website.isEmpty() ||
        username.isEmpty() ||
        password.isEmpty())
    {
        QMessageBox::warning(
            this,
            "Invalid Input",
            "Please fill in all fields."
        );

        return;
    }


    // --------------------------------------------------------
    // Create PasswordEntry
    // --------------------------------------------------------

    PasswordEntry entry(
        0,
        website,
        username,
        password
    );


    // --------------------------------------------------------
    // Encrypt and save
    // --------------------------------------------------------

    if (!database->addPassword(entry))
    {
        QMessageBox::critical(
            this,
            "Error",
            "Failed to save password."
        );

        return;
    }


    QMessageBox::information(
        this,
        "Success",
        "Password encrypted and stored successfully."
    );


    // --------------------------------------------------------
    // Clear input fields
    // --------------------------------------------------------

    websiteInput->clear();

    usernameInput->clear();

    passwordInput->clear();


    // --------------------------------------------------------
    // Refresh table
    // --------------------------------------------------------

    loadPasswords();
}


// ============================================================
// Load passwords
// ============================================================

void Dashboard::loadPasswords()
{
    /*
     * Password retrieval will be added in the next step.
     *
     * The GUI does not directly access SQLite.
     * Database operations remain inside Database.cpp.
     */

    passwordTable->setRowCount(0);
}


// ============================================================
// Lock
// ============================================================

void Dashboard::lock()
{
    // --------------------------------------------------------
    // Remove encryption key from memory
    // --------------------------------------------------------

    database->clearEncryptionKey();


    QMessageBox::information(
        this,
        "Locked",
        "Password Manager has been locked."
    );


    // --------------------------------------------------------
    // Tell LoginWindow to show itself again
    // --------------------------------------------------------

    emit logoutRequested();


    // --------------------------------------------------------
    // Close Dashboard
    // --------------------------------------------------------

    close();
}