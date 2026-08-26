#include <QApplication>
#include <QDebug>

#include "Database/Database.h"
#include "Authentication/Authentication.h"
#include "Qt GUI/LoginWindow.h"

int main(int argc, char *argv[])
{
    qDebug() << "PROGRAM STARTED";

    QApplication app(argc, argv);

    qDebug() << "QApplication created";

    Database database;

    qDebug() << "Database object created";

    if (!database.connect())
    {
        qDebug() << "DATABASE CONNECTION FAILED";
        return 1;
    }

    qDebug() << "Database connected";

    if (!database.createTables())
    {
        qDebug() << "TABLE CREATION FAILED";
        return 1;
    }

    qDebug() << "Tables created";

    Authentication authentication;

    qDebug() << "Authentication object created";

    LoginWindow window(
        &database,
        &authentication
    );

    qDebug() << "LoginWindow object created";

    window.show();

    qDebug() << "LoginWindow shown";

    int result = app.exec();

    qDebug() << "Application exited with code:"
             << result;

    return result;
}