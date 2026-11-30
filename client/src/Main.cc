#include <global.hpp>
#include <Havoc/Havoc.hpp>
#include <QTimer>
#include <cstdlib>
#include <unistd.h>

auto main(
    int    argc,
    char** argv
) -> int {
    qputenv( "QT_LOGGING_RULES", "kf.*=false;qt.*=false" );
    if ( !qEnvironmentVariableIsSet( "XDG_RUNTIME_DIR" ) )
        qputenv( "XDG_RUNTIME_DIR", QByteArray( "/tmp/runtime-" ) + QByteArray::number( getuid() ) );

    auto HavocApp = QApplication( argc, argv );
    auto Status   = 0;

    QGuiApplication::setWindowIcon( QIcon( ":/Havoc.ico" ) );

    HavocNamespace::HavocApplication = new HavocNamespace::HavocSpace::Havoc( new QMainWindow );
    HavocNamespace::HavocApplication->Init( argc, argv );

    Status = QApplication::exec();

    spdlog::info( "Havoc Application status: {}", Status );

    return Status;
}
