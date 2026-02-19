import os
import requests
import feedparser
from datetime import datetime, timedelta
from dotenv import load_dotenv

load_dotenv()

class SocialMediaCollector:
    """Collect threat intel from social media platforms"""
    
    def __init__(self):
        self.twitter_bearer = os.getenv("TWITTER_BEARER_TOKEN")
        self.reddit_client_id = os.getenv("REDDIT_CLIENT_ID")
        self.reddit_secret = os.getenv("REDDIT_CLIENT_SECRET")
        
        # Security researchers to monitor on X/Twitter
        self.security_accounts = [
            "iancoldwater",      # Kubernetes security
            "jessfraz",          # Container security
            "mauilion",          # Kubernetes
            "bradgeesaman",      # Cloud security
            "lizrice",           # Container security
            "mhausenblas",       # Kubernetes
            "brompwnie",         # Container breakout
            "tabbysable",        # Cloud security
            "antitree",          # Container security
            "raesene",           # Container security
        ]
        
        # Subreddits to monitor
        self.subreddits = [
            "netsec",
            "kubernetes",
            "docker",
            "devops",
            "blueteamsec",
        ]
    
    def fetch_twitter_posts(self, keywords=None, hours_back=24):
        """Fetch recent posts from X/Twitter using API v2"""
        if not self.twitter_bearer:
            print("⚠️  TWITTER_BEARER_TOKEN not configured - using RSS fallback")
            return self._fetch_nitter_rss()
        
        if keywords is None:
            keywords = ["container escape", "kubernetes exploit", "docker breakout", 
                       "pod privilege escalation", "container security"]
        
        headers = {"Authorization": f"Bearer {self.twitter_bearer}"}
        since_time = (datetime.now() - timedelta(hours=hours_back)).isoformat() + "Z"
        
        query = " OR ".join([f'"{kw}"' for kw in keywords]) + " -is:retweet lang:en"
        
        params = {
            "query": query,
            "max_results": 50,
            "start_time": since_time,
            "tweet.fields": "created_at,author_id,public_metrics,entities",
            "expansions": "author_id",
            "user.fields": "username,name,verified"
        }
        
        try:
            response = requests.get(
                "https://api.twitter.com/2/tweets/search/recent",
                headers=headers,
                params=params,
                timeout=10
            )
            
            if response.status_code == 200:
                data = response.json()
                posts = []
                
                users = {u["id"]: u for u in data.get("includes", {}).get("users", [])}
                
                for tweet in data.get("data", []):
                    author = users.get(tweet["author_id"], {})
                    posts.append({
                        "platform": "twitter",
                        "text": tweet["text"],
                        "author": author.get("username", "unknown"),
                        "author_name": author.get("name", ""),
                        "verified": author.get("verified", False),
                        "url": f"https://twitter.com/{author.get('username')}/status/{tweet['id']}",
                        "created_at": tweet["created_at"],
                        "engagement": tweet["public_metrics"]["like_count"] + tweet["public_metrics"]["retweet_count"]
                    })
                
                print(f"✅ Found {len(posts)} Twitter posts")
                return posts
            else:
                print(f"❌ Twitter API error: {response.status_code}")
                return []
        
        except Exception as e:
            print(f"❌ Twitter fetch error: {e}")
            return []
    
    def _fetch_nitter_rss(self):
        """Fallback: Use Nitter RSS (no API key needed)"""
        posts = []
        nitter_instance = "https://nitter.net"  # Public Nitter instance
        
        for account in self.security_accounts[:5]:  # Limit to 5 accounts
            try:
                feed_url = f"{nitter_instance}/{account}/rss"
                feed = feedparser.parse(feed_url)
                
                for entry in feed.entries[:5]:  # Latest 5 posts per account
                    posts.append({
                        "platform": "twitter",
                        "text": entry.get("description", entry.get("summary", "")),
                        "author": account,
                        "author_name": feed.feed.get("title", ""),
                        "verified": True,  # Assume security researchers are verified
                        "url": entry.get("link", ""),
                        "created_at": entry.get("published", ""),
                        "engagement": 0
                    })
                
                print(f"✅ Fetched {len(posts)} posts from @{account} (RSS)")
            except Exception as e:
                print(f"⚠️  Failed to fetch @{account}: {e}")
        
        return posts
    
    def fetch_reddit_posts(self, hours_back=24):
        """Fetch posts from security-related subreddits"""
        posts = []
        
        for subreddit in self.subreddits:
            try:
                url = f"https://www.reddit.com/r/{subreddit}/new.json"
                headers = {"User-Agent": "Container-Security-Intel/1.0"}
                
                response = requests.get(url, headers=headers, timeout=10)
                
                if response.status_code == 200:
                    data = response.json()
                    cutoff_time = datetime.now() - timedelta(hours=hours_back)
                    
                    for post in data["data"]["children"]:
                        post_data = post["data"]
                        post_time = datetime.fromtimestamp(post_data["created_utc"])
                        
                        if post_time < cutoff_time:
                            continue
                        
                        # Filter for container/kubernetes related posts
                        title_lower = post_data["title"].lower()
                        if any(kw in title_lower for kw in ["container", "kubernetes", "docker", "k8s", "pod"]):
                            posts.append({
                                "platform": "reddit",
                                "text": f"{post_data['title']}\n\n{post_data.get('selftext', '')}",
                                "author": post_data["author"],
                                "subreddit": subreddit,
                                "url": f"https://reddit.com{post_data['permalink']}",
                                "created_at": post_time.isoformat(),
                                "engagement": post_data["score"] + post_data["num_comments"]
                            })
                
                print(f"✅ Found {len([p for p in posts if p.get('subreddit') == subreddit])} posts from r/{subreddit}")
            
            except Exception as e:
                print(f"⚠️  Failed to fetch r/{subreddit}: {e}")
        
        return posts
    
    def fetch_github_discussions(self):
        """Fetch security discussions from GitHub (Kubernetes, Docker repos)"""
        repos = [
            "kubernetes/kubernetes",
            "docker/docker",
            "aquasecurity/trivy",
            "falcosecurity/falco"
        ]
        
        posts = []
        
        for repo in repos:
            try:
                url = f"https://api.github.com/repos/{repo}/issues"
                params = {"state": "open", "labels": "security", "per_page": 10}
                headers = {"Accept": "application/vnd.github.v3+json"}
                
                response = requests.get(url, params=params, headers=headers, timeout=10)
                
                if response.status_code == 200:
                    for issue in response.json():
                        posts.append({
                            "platform": "github",
                            "text": f"{issue['title']}\n\n{issue.get('body', '')[:500]}",
                            "author": issue["user"]["login"],
                            "repo": repo,
                            "url": issue["html_url"],
                            "created_at": issue["created_at"],
                            "engagement": issue["comments"]
                        })
                
                print(f"✅ Found {len([p for p in posts if p.get('repo') == repo])} issues from {repo}")
            
            except Exception as e:
                print(f"⚠️  Failed to fetch {repo}: {e}")
        
        return posts
    
    def get_all_posts(self):
        """Fetch from all social media sources"""
        all_posts = []
        
        print("\n🔍 Fetching from social media sources...")
        
        # Twitter/X
        twitter_posts = self.fetch_twitter_posts()
        all_posts.extend(twitter_posts)
        
        # Reddit
        reddit_posts = self.fetch_reddit_posts()
        all_posts.extend(reddit_posts)
        
        # GitHub
        github_posts = self.fetch_github_discussions()
        all_posts.extend(github_posts)
        
        # Sort by engagement
        all_posts.sort(key=lambda x: x.get("engagement", 0), reverse=True)
        
        print(f"\n✅ Total posts collected: {len(all_posts)}")
        print(f"   Twitter: {len([p for p in all_posts if p['platform'] == 'twitter'])}")
        print(f"   Reddit: {len([p for p in all_posts if p['platform'] == 'reddit'])}")
        print(f"   GitHub: {len([p for p in all_posts if p['platform'] == 'github'])}")
        
        return all_posts


if __name__ == "__main__":
    collector = SocialMediaCollector()
    posts = collector.get_all_posts()
    
    print("\n📌 Top 5 posts by engagement:")
    for i, post in enumerate(posts[:5], 1):
        print(f"\n{i}. [{post['platform'].upper()}] @{post['author']}")
        print(f"   {post['text'][:100]}...")
        print(f"   🔗 {post['url']}")
        print(f"   💬 Engagement: {post['engagement']}")
