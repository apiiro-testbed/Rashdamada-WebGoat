var dataFetched = false;

// Parses an untrusted HTML string and returns an array of sanitized DOM nodes.
// Uses DOMParser, which does NOT execute scripts during parsing, and then
// removes any <script> elements and inline event handler attributes (on*)
// as well as javascript: URLs from URL-bearing attributes before the caller
// inserts the nodes into the live document. This is the mitigation for the
// reflected XSS sink in ajaxFunction (CWE-79).
function sanitizeHtmlFragment(htmlString) {
	var nodes = [];
	if (typeof htmlString !== "string" || htmlString.length === 0) {
		return nodes;
	}
	var parsed;
	try {
		parsed = new DOMParser().parseFromString(htmlString, "text/html");
	} catch (e) {
		return nodes;
	}
	if (!parsed || !parsed.body) {
		return nodes;
	}

	// Drop every <script> element wholesale.
	var scripts = parsed.querySelectorAll("script");
	for (var s = 0; s < scripts.length; s++) {
		if (scripts[s].parentNode) {
			scripts[s].parentNode.removeChild(scripts[s]);
		}
	}

	// Strip dangerous attributes from every remaining element.
	var urlAttrs = /^(href|src|xlink:href|action|formaction|background|poster|srcdoc)$/i;
	var jsUrl = /^\s*javascript:/i;
	var all = parsed.body.querySelectorAll("*");
	for (var i = 0; i < all.length; i++) {
		var attrs = all[i].attributes;
		for (var k = attrs.length - 1; k >= 0; k--) {
			var attrName = attrs[k].name;
			var attrValue = attrs[k].value || "";
			if (attrName.toLowerCase().indexOf("on") === 0) {
				all[i].removeAttribute(attrName);
			} else if (urlAttrs.test(attrName) && jsUrl.test(attrValue)) {
				all[i].removeAttribute(attrName);
			}
		}
	}

	// Collect the sanitized top-level nodes for the caller to insert.
	while (parsed.body.firstChild) {
		nodes.push(parsed.body.firstChild);
		parsed.body.removeChild(parsed.body.firstChild);
	}
	return nodes;
}

function selectUser(){

		var newEmployeeID = document.getElementById("UserSelect").options[document.getElementById("UserSelect").selectedIndex].value;

	    if (navigator.userAgent.indexOf("MSIE ") == -1)
    {
			document.getElementById("employeeRecord").innerHTML = document.getElementById(newEmployeeID).innerHTML;
    }
    else
    {
    		//IE is a buggy ....

		var TR = document.createElement("tr");
    	var TD0 = document.createElement("td");
    	var TD1 = document.createElement("td");
    	var TD2 = document.createElement("td");
    	var TD3 = document.createElement("td");
    	var TD4 = document.createElement("td");
    	
    	var text0 = document.createTextNode(document.getElementById(newEmployeeID).childNodes[0].firstChild.nodeValue);
    	var text1 = document.createTextNode(document.getElementById(newEmployeeID).childNodes[1].firstChild.nodeValue);
    	var text2 = document.createTextNode(document.getElementById(newEmployeeID).childNodes[2].firstChild.nodeValue);
    	var text3 = document.createTextNode(document.getElementById(newEmployeeID).childNodes[3].firstChild.nodeValue);
    	var text4 = document.createTextNode(document.getElementById(newEmployeeID).childNodes[4].firstChild.nodeValue);

    	TD0.appendChild(text0);
    	TD1.appendChild(text1);
    	TD2.appendChild(text2);
    	TD3.appendChild(text3);
    	TD4.appendChild(text4);
    	
    	TR.appendChild(TD0);
    	TR.appendChild(TD1);
    	TR.appendChild(TD2);
    	TR.appendChild(TD3);
    	TR.appendChild(TD4);
    	
    	document.getElementById("employeeRecord").appendChild(TR);    	
    }   
    
}


function fetchUserData(){
	if(!dataFetched){
		dataFetched = true;		
		ajaxFunction(document.getElementById("userID").value);
	}
}





function ajaxFunction(userId)
  {
         
	var xmlHttp;
  try
    {

    // Firefox, Opera 8.0+, Safari
    xmlHttp=new XMLHttpRequest();

    }
  catch (e)
    {
 
    // Internet Explorer
    try
      {
      xmlHttp=new ActiveXObject("Msxml2.XMLHTTP");
      }
    catch (e)
      {
      try
        {
       
        xmlHttp=new ActiveXObject("Microsoft.XMLHTTP");
        }
      catch (e)
        {
        alert("Your browser does not support AJAX!");
        return false;
        }
      }
    }
    xmlHttp.onreadystatechange=function()
      {
      var result = xmlHttp.responseText;

      if(xmlHttp.readyState==4)
        {
        	//We need to do this because IE is buggy
        	var newdiv = document.createElement("div");
        	// Fix for CWE-79 (XSS): the server response is untrusted (it reflects
        	// the userId query parameter). Instead of assigning it directly to
        	// innerHTML, parse it with DOMParser (which does not execute scripts)
        	// and strip any <script> tags and inline event handler attributes
        	// before attaching the nodes to the live document.
        	var sanitizedNodes = sanitizeHtmlFragment(result);
        	for (var i = 0; i < sanitizedNodes.length; i++) {
        		newdiv.appendChild(sanitizedNodes[i]);
        	}
        	var container = document.getElementById("hiddenEmployeeRecords");
        	container.appendChild(newdiv);
        }
      }
    xmlHttp.open("GET","lessons/Ajax/clientSideFiltering.jsp?userId=" + userId,true);
    xmlHttp.send(null);
  }