#include <stdio.h>
#include <stdlib.h>
#include <dirent.h>
#include <string.h>
#include <unistd.h>
#include <dlfcn.h>

#include "utils.h"
#include "ptrace.h"

pid_t scanproc(char* processName)
{
	if(processName == NULL) return -1;
	struct dirent *procDirs;
	DIR *directory = opendir("/proc/");
	if (directory) {
		while ((procDirs = readdir(directory)) != NULL) {
			if (procDirs->d_type != DT_DIR) continue;
			pid_t pid = atoi(procDirs->d_name);
			int exePathLen = 10 + strlen(procDirs->d_name) + 1;
			char* exePath = malloc(exePathLen * sizeof(char));
			if(exePath == NULL) continue;
			sprintf(exePath, "/proc/%s/exe", procDirs->d_name);
			exePath[exePathLen-1] = '\0';
			char* exeBuf = malloc(PATH_MAX * sizeof(char));
			if(exeBuf == NULL) { free(exePath); continue; }
			ssize_t len = readlink(exePath, exeBuf, PATH_MAX - 1);
			if(len == -1) { free(exePath); free(exeBuf); continue; }
			exeBuf[len] = '\0';
			char* exeName = NULL;
			char* exeToken = strtok(exeBuf, "/");
			while(exeToken) { exeName = exeToken; exeToken = strtok(NULL, "/"); }
			if(strcmp(exeName, processName) == 0) {
				free(exePath); free(exeBuf); closedir(directory);
				return pid;
			}
			free(exePath); free(exeBuf);
		}
		closedir(directory);
	}
	return -1;
}

long scan_free_page(pid_t pid)
{
	FILE *fp; char filename[30]; char line[850]; long addr; char str[20]; char perms[5];
	sprintf(filename, "/proc/%d/maps", pid);
	fp = fopen(filename, "r");
	if(fp == NULL) exit(1);
	while(fgets(line, 850, fp) != NULL) {
		sscanf(line, "%lx-%*lx %s %*s %s %*d", &addr, perms, str);
		if(strstr(perms, "x") != NULL) break;
	}
	fclose(fp);
	return addr;
}

long get_modbase(pid_t pid)
{
	FILE *fp; char filename[30]; char line[850]; long addr;
	sprintf(filename, "/proc/%d/maps", pid);
	fp = fopen(filename, "r");
	if(fp == NULL) exit(1);
	while(fgets(line, 850, fp) != NULL) {
		sscanf(line, "%lx-%*lx %*s %*s %*s %*d", &addr);
		if(strstr(line, "libc-") != NULL || strstr(line, "libc.so") != NULL) break;
	}
	fclose(fp);
	return addr;
}

int is_mod_loaded(pid_t pid, char* libname)
{
	FILE *fp; char filename[30]; char line[850]; long addr;
	sprintf(filename, "/proc/%d/maps", pid);
	fp = fopen(filename, "r");
	if(fp == NULL) exit(1);
	while(fgets(line, 850, fp) != NULL) {
		if(strstr(line, libname) != NULL) { fclose(fp); return 1; }
	}
	fclose(fp);
	return 0;
}

long sym_addr(char* funcName)
{
	void* self = dlopen("libc.so.6", RTLD_LAZY);
	void* funcAddr = dlsym(self, funcName);
	return (long)funcAddr;
}

long sym_dl_addr(void)
{
	long addr = sym_addr("__libc_dlopen_mode");
	if (!addr) addr = sym_addr("dlopen");
	return addr;
}

unsigned char* scan_ret(void* endAddr)
{
	unsigned char* retInstAddr = endAddr;
	while(*retInstAddr != OP_RET) retInstAddr--;
	return retInstAddr;
}

long scangadget(pid_t target, long startAddr, long searchLen)
{
#ifndef __x86_64__
	(void)target; (void)startAddr; (void)searchLen;
	return 0;
#else
	unsigned char buf[4096]; long offset = 0;
	while (offset < searchLen) {
		long chunk = 4096;
		if (offset + chunk > searchLen) chunk = searchLen - offset;
		proc_read(target, startAddr + offset, buf, chunk);
		for (int i = 0; i < chunk - 1; i++) {
			if (buf[i] == 0x0F && buf[i+1] == 0x05)
				return startAddr + offset + i;
		}
		offset += chunk;
	}
	return 0;
#endif
}

void pr_usage(char* name)
{
	printf("usage: %s [-n process-name] [-p pid] [library-to-inject]\n", name);
}
