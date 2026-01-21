FROM python:3.9-slim

# 1. 安装系统级依赖 (Nmap)
#这一层变动最少，放在最前面
RUN apt-get update && \
    apt-get install -y nmap && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /app

# 2. 【关键步骤】先只复制 requirements.txt
# 这样做的好处是：只要 requirements.txt 没变，
# Docker 就会使用缓存，跳过下面的 pip install 步骤，
# 哪怕你天天改 app.py，构建速度也会像闪电一样快。
COPY requirements.txt .

# 3. 安装 Python 依赖
# --no-cache-dir: 减小镜像体积
# -i ...: 使用清华源加速下载
RUN pip install --no-cache-dir -r requirements.txt -i https://pypi.tuna.tsinghua.edu.cn/simple

# 4. 最后才复制其余的项目代码 (app.py, templates, static 等)
COPY . .

# 5. 暴露端口
EXPOSE 5002

# 6. 启动命令
CMD ["python", "-u", "app.py"]
