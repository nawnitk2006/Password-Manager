#ifndef LOGINWINDOW_H
#define LOGINWINDOW_H

#include <QWidget>

class QLineEdit;
class QPushButton;
class QLabel;

class Database;
class Authentication;
class Dashboard;

class LoginWindow : public QWidget
{
    Q_OBJECT

public:

    explicit LoginWindow(
        Database* database,
        Authentication* authentication,
        QWidget* parent = nullptr
    );

private slots:

    void handleLogin();

    void handleCreateMasterPassword();

    void handleSwitchMode();

    void handleLogout();

private:

    void setupUI();

    void showLoginMode();

    void showCreateMode();

    Database* database;

    Authentication* authentication;

    Dashboard* dashboard;

    QLabel* titleLabel;

    QLabel* messageLabel;

    QLabel* passwordLabel;

    QLabel* confirmPasswordLabel;

    QLineEdit* passwordInput;

    QLineEdit* confirmPasswordInput;

    QPushButton* actionButton;

    QPushButton* switchButton;

    bool createMode;
};

#endif