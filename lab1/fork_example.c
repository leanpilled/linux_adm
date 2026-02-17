#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>

int main(void) {
    pid_t parent_pid = getpid();
    printf("PID родительского процесса: %d\n", parent_pid);

    // Создаём новый процесс
    pid_t pid = fork();

    if (pid < 0) {
        perror("fork failure");
        return 1;
    } else if (pid == 0) {
        // Находимся в дочернем процессе, fork() возвращает '0' в дочернем процессе
        printf("Print from [child] process: child_pid=%d\n", getpid());
        sleep(300); // делаем задержку; аргумент в секундах
        printf("Print from [child] process AFTER sleep");
        // _exit(42); // в _exit можно использовать любое осмысленное значение
        char* args[] = { "/bin/ls", "-1", NULL}; 
        printf("ls выведет список файлов в текущей директории:\n");
        execve("/bin/ls", args, NULL); 
    } else if (pid > 0) {
        // fork() возвращает родительскому процессу значение PID созданного child.
        printf("Print from [parent] process: parent_pid=%d child_pid=%d\n", getpid(), pid);
        sleep(300);
        // Переменная для хранения статуса завершения дочернего процесса
        // (в неё по битам упакована информация о состоянии дочернего процесса).
        int state = 0;
        
        // Ждем завершения дочернего процесса, состояние записываем в "state"
        for (;;) {
            printf("1\n");
            pid_t res = waitpid(pid, &state, WUNTRACED | WCONTINUED);
            if (res < 0) {
                perror("waitpid");
                return 1;
            }

            // WIFEXITED(state) — это макрос, который проверяет,
            // завершился ли дочерний процесс нормальным образом
            if (WIFEXITED(state)) {
                printf("Print from [parent]: child process exited with status code = %d\n", WEXITSTATUS(state));
                break;
            
            // WIFSIGNALED(state) — это макрос, который проверяет,
            // завершился ли дочерний процесс из-за сигнала.
            } else if (WIFSIGNALED(state)) {
                printf("[parent] child killed by signal=%d\n", WTERMSIG(state));
                break;
            
            // WIFSTOPPED(state) — это макрос, который сообщает,
            // что дочерний процесс не завершился, был остановлен сигналом
            // и может быть продолжен.
            } else if (WIFSTOPPED(state)) {
                printf("[parent] child stopped by signal=%d\n", WSTOPSIG(state));
            
            // WIFCONTINUED(state) — это макрос, который сообщает
            // родительскому процессу, что дочерний процесс был
            // продолжен после остановки.
            } else if (WIFCONTINUED(state)) {
                printf("[parent] child continued\n");
            }
        }
    }

    return 0;
}