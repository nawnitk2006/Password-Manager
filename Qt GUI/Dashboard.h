#ifndef DASHBOARD_H
#define DASHBOARD_H

#include <QWidget>

class Database;

class QLineEdit;
class QPushButton;
class QTableWidget;

class Dashboard : public QWidget
{
    Q_OBJECT

public:

    explicit Dashboard(
        Database* database,
        QWidget* parent = nullptr
    );

signals:

    void logoutRequested();

private slots:

    void addPassword();

    void lock();

private:

    void setupUI();

    void loadPasswords();

    Database* database;

    QTableWidget* passwordTable;

    QLineEdit* websiteInput;

    QLineEdit* usernameInput;

    QLineEdit* passwordInput;

    QPushButton* addButton;

    QPushButton* lockButton;
};

#endif